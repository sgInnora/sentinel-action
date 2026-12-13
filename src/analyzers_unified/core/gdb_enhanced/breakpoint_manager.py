"""
智能断点管理器
=============

提供智能断点设置、管理和分析功能，集成AI助手进行断点优化。

主要功能:
- 基于漏洞类型的智能断点设置
- 断点命中分析和上下文收集
- 条件断点和观察点管理
- AI辅助断点优化
"""

import asyncio
import logging
import uuid
from dataclasses import dataclass, field
from datetime import datetime
from enum import Enum
from typing import Any, Dict, List, Optional, Set


logger = logging.getLogger(__name__)


class BreakpointType(Enum):
    """断点类型"""

    FUNCTION = "function"
    ADDRESS = "address"
    LINE = "line"
    CONDITIONAL = "conditional"
    WATCHPOINT = "watchpoint"
    CATCHPOINT = "catchpoint"


class VulnerabilityType(Enum):
    """漏洞类型"""

    BUFFER_OVERFLOW = "buffer_overflow"
    NULL_POINTER = "null_pointer"
    FORMAT_STRING = "format_string"
    INTEGER_OVERFLOW = "integer_overflow"
    USE_AFTER_FREE = "use_after_free"
    DOUBLE_FREE = "double_free"
    MEMORY_LEAK = "memory_leak"
    RACE_CONDITION = "race_condition"


@dataclass
class SmartBreakpoint:
    """智能断点信息"""

    breakpoint_id: str
    bp_type: BreakpointType
    location: str  # 函数名、地址或文件:行号
    vulnerability_type: VulnerabilityType
    reason: str
    conditions: List[str] = field(default_factory=list)
    hit_count: int = 0
    created_at: datetime = field(default_factory=datetime.now)
    is_active: bool = True
    ai_confidence: float = 0.0
    context_data: Dict[str, Any] = field(default_factory=dict)


@dataclass
class BreakpointHit:
    """断点命中记录"""

    hit_id: str
    breakpoint_id: str
    timestamp: datetime = field(default_factory=datetime.now)
    context: Dict[str, Any] = field(default_factory=dict)
    analysis_result: Dict[str, Any] = field(default_factory=dict)


class IntelligentBreakpointManager:
    """智能断点管理器"""

    def __init__(self, gdb_manager: Any) -> None:
        """
        初始化智能断点管理器

        Args:
            gdb_manager: GDB管理器实例
        """
        self.gdb_manager = gdb_manager
        self.breakpoints: Dict[str, SmartBreakpoint] = {}
        self.hit_history: List[BreakpointHit] = []

        # 漏洞模式和对应的函数
        self.vulnerability_patterns = {
            VulnerabilityType.BUFFER_OVERFLOW: {
                "functions": ["strcpy", "strcat", "sprintf", "gets", "scanf", "memcpy", "strncpy"],
                "patterns": ["buffer", "overflow", "bounds"],
                "gdb_commands": ["info frame", "x/32wx $sp", "info registers"],
            },
            VulnerabilityType.NULL_POINTER: {
                "functions": ["malloc", "calloc", "realloc", "free"],
                "patterns": ["null", "nullptr", "dereference"],
                "gdb_commands": ["info registers", "x/gx $rax", "x/gx $rdi"],
            },
            VulnerabilityType.FORMAT_STRING: {
                "functions": ["printf", "fprintf", "sprintf", "snprintf", "vprintf"],
                "patterns": ["format", "string", "%n", "%x"],
                "gdb_commands": ["info frame", "x/s $rdi", "x/s $rsi"],
            },
            VulnerabilityType.USE_AFTER_FREE: {
                "functions": ["free", "malloc", "realloc"],
                "patterns": ["use", "after", "free", "dangling"],
                "gdb_commands": ["info heap", "x/32wx", "info registers"],
            },
            VulnerabilityType.DOUBLE_FREE: {
                "functions": ["free"],
                "patterns": ["double", "free", "corruption"],
                "gdb_commands": ["info heap", "bt", "info registers"],
            },
        }

        logger.info("智能断点管理器初始化完成")

    async def set_smart_breakpoints(
        self, session: Any, vulnerability_hints: List[str], use_ai: bool = True
    ) -> Dict[str, Any]:
        """
        基于漏洞提示设置智能断点

        Args:
            session: GDB会话对象
            vulnerability_hints: 漏洞提示列表
            use_ai: 是否使用AI辅助

        Returns:
            断点设置结果
        """
        try:
            # 解析漏洞类型
            vuln_types = self._parse_vulnerability_hints(vulnerability_hints)

            # 收集目标函数和位置
            target_locations = await self._identify_target_locations(session, vuln_types, use_ai)

            # 设置断点
            set_breakpoints = []
            for location_info in target_locations:
                bp = await self._set_single_breakpoint(session, location_info)
                if bp:
                    set_breakpoints.append(bp)

            result = {
                "success": True,
                "session_id": session.session_id,
                "vulnerability_types": [vt.value for vt in vuln_types],
                "breakpoints": [
                    {
                        "id": bp.breakpoint_id,
                        "type": bp.bp_type.value,
                        "location": bp.location,
                        "vulnerability": bp.vulnerability_type.value,
                        "reason": bp.reason,
                        "ai_confidence": bp.ai_confidence,
                    }
                    for bp in set_breakpoints
                ],
                "total_set": len(set_breakpoints),
            }

            logger.info(f"智能断点设置完成: {len(set_breakpoints)}个断点")
            return result

        except Exception as e:
            logger.error(f"智能断点设置失败: {e}")
            return {"success": False, "error": str(e)}

    def _parse_vulnerability_hints(self, hints: List[str]) -> List[VulnerabilityType]:
        """解析漏洞提示为漏洞类型"""
        vuln_types = []
        hint_mapping = {
            "buffer_overflow": VulnerabilityType.BUFFER_OVERFLOW,
            "overflow": VulnerabilityType.BUFFER_OVERFLOW,
            "null_pointer": VulnerabilityType.NULL_POINTER,
            "nullptr": VulnerabilityType.NULL_POINTER,
            "format_string": VulnerabilityType.FORMAT_STRING,
            "format": VulnerabilityType.FORMAT_STRING,
            "integer_overflow": VulnerabilityType.INTEGER_OVERFLOW,
            "use_after_free": VulnerabilityType.USE_AFTER_FREE,
            "uaf": VulnerabilityType.USE_AFTER_FREE,
            "double_free": VulnerabilityType.DOUBLE_FREE,
            "memory_leak": VulnerabilityType.MEMORY_LEAK,
            "race_condition": VulnerabilityType.RACE_CONDITION,
        }

        for hint in hints:
            hint_lower = hint.lower().strip()
            for key, vuln_type in hint_mapping.items():
                if key in hint_lower:
                    if vuln_type not in vuln_types:
                        vuln_types.append(vuln_type)
                    break

        # 如果没有匹配到具体类型，默认设置常见漏洞
        if not vuln_types:
            vuln_types = [
                VulnerabilityType.BUFFER_OVERFLOW,
                VulnerabilityType.NULL_POINTER,
                VulnerabilityType.FORMAT_STRING,
            ]

        return vuln_types

    async def _identify_target_locations(
        self, session: Any, vuln_types: List[VulnerabilityType], use_ai: bool
    ) -> List[Dict[str, Any]]:
        """识别目标断点位置"""
        target_locations = []

        try:
            # 获取二进制信息
            binary_info = await self._get_binary_info(session)

            # 基于漏洞类型确定目标函数
            for vuln_type in vuln_types:
                pattern = self.vulnerability_patterns.get(vuln_type, {})
                target_functions = pattern.get("functions", [])

                # 检查函数是否存在
                existing_functions = await self._find_existing_functions(session, target_functions)

                for func in existing_functions:
                    location_info = {
                        "type": BreakpointType.FUNCTION,
                        "location": func["name"],
                        "address": func.get("address"),
                        "vulnerability_type": vuln_type,
                        "reason": f"监控{vuln_type.value}相关函数: {func['name']}",
                        "ai_confidence": 0.8,  # 基础置信度
                        "gdb_commands": pattern.get("gdb_commands", []),
                    }
                    target_locations.append(location_info)

            # 如果启用AI，进行进一步分析
            if use_ai and self.gdb_manager.ai_assistant:
                ai_locations = await self._get_ai_suggested_locations(
                    session, binary_info, vuln_types
                )
                target_locations.extend(ai_locations)

            return target_locations

        except Exception as e:
            logger.error(f"识别目标位置失败: {e}")
            return []

    async def _get_binary_info(self, session: Any) -> Dict[str, Any]:
        """获取二进制文件信息"""
        binary_info = {"binary_path": session.binary_path}

        try:
            # 获取函数列表
            result = await self.gdb_manager.execute_gdb_command(
                session.session_id, "info functions", timeout=15.0
            )
            if result.get("success"):
                binary_info["functions"] = result["response"]

            # 获取符号信息
            result = await self.gdb_manager.execute_gdb_command(
                session.session_id, "info variables", timeout=10.0
            )
            if result.get("success"):
                binary_info["variables"] = result["response"]

            return binary_info

        except Exception as e:
            logger.warning(f"获取二进制信息失败: {e}")
            return binary_info

    async def _find_existing_functions(
        self, session: Any, target_functions: List[str]
    ) -> List[Dict[str, Any]]:
        """查找存在的目标函数"""
        existing_functions = []

        for func_name in target_functions:
            try:
                # 检查函数是否存在
                result = await self.gdb_manager.execute_gdb_command(
                    session.session_id, f"info address {func_name}", timeout=5.0
                )

                if result.get("success") and "no symbol" not in result["response"].lower():
                    existing_functions.append(
                        {
                            "name": func_name,
                            "address": self._extract_address_from_response(result["response"]),
                        }
                    )

            except Exception as e:
                logger.debug(f"检查函数{func_name}失败: {e}")
                continue

        return existing_functions

    def _extract_address_from_response(self, response: str) -> Optional[str]:
        """从GDB响应中提取地址"""
        import re

        # 查找十六进制地址模式
        match = re.search(r"0x[0-9a-fA-F]+", response)
        return match.group(0) if match else None

    async def _get_ai_suggested_locations(
        self, session: Any, binary_info: Dict[str, Any], vuln_types: List[VulnerabilityType]
    ) -> List[Dict[str, Any]]:
        """获取AI建议的断点位置"""
        try:
            if not self.gdb_manager.ai_assistant:
                return []

            # 构建AI分析请求
            ai_request = {
                "binary_info": binary_info,
                "vulnerability_types": [vt.value for vt in vuln_types],
                "task": "suggest_breakpoint_locations",
            }

            ai_result = await self.gdb_manager.ai_assistant.suggest_breakpoint_locations(ai_request)

            # 解析AI建议
            ai_locations = []
            suggestions = ai_result.get("suggestions", [])

            for suggestion in suggestions:
                location_info = {
                    "type": BreakpointType.ADDRESS,
                    "location": suggestion.get("location"),
                    "vulnerability_type": VulnerabilityType(suggestion.get("vulnerability_type")),
                    "reason": suggestion.get("reason", "AI建议的断点位置"),
                    "ai_confidence": suggestion.get("confidence", 0.5),
                    "gdb_commands": suggestion.get("commands", []),
                }
                ai_locations.append(location_info)

            return ai_locations

        except Exception as e:
            logger.warning(f"AI断点建议获取失败: {e}")
            return []

    async def _set_single_breakpoint(
        self, session: Any, location_info: Dict[str, Any]
    ) -> Optional[SmartBreakpoint]:
        """设置单个断点"""
        try:
            bp_id = str(uuid.uuid4())
            bp_type = location_info["type"]
            location = location_info["location"]

            # 构建GDB断点命令
            if bp_type == BreakpointType.FUNCTION:
                gdb_command = f"break {location}"
            elif bp_type == BreakpointType.ADDRESS:
                gdb_command = f"break *{location}"
            else:
                gdb_command = f"break {location}"

            # 执行GDB命令
            result = await self.gdb_manager.execute_gdb_command(
                session.session_id, gdb_command, timeout=10.0
            )

            if not result.get("success"):
                logger.warning(f"断点设置失败: {gdb_command}")
                return None

            # 创建智能断点对象
            smart_bp = SmartBreakpoint(
                breakpoint_id=bp_id,
                bp_type=bp_type,
                location=location,
                vulnerability_type=location_info["vulnerability_type"],
                reason=location_info["reason"],
                ai_confidence=location_info.get("ai_confidence", 0.0),
                context_data={
                    "gdb_commands": location_info.get("gdb_commands", []),
                    "session_id": session.session_id,
                },
            )

            # 注册断点
            self.breakpoints[bp_id] = smart_bp
            session.breakpoints[bp_id] = smart_bp

            logger.debug(f"断点设置成功: {location} ({bp_type.value})")
            return smart_bp

        except Exception as e:
            logger.error(f"设置断点失败: {e}")
            return None

    async def analyze_breakpoint_hit(self, session_id: str, breakpoint_id: str) -> Dict[str, Any]:
        """
        分析断点命中情况

        Args:
            session_id: 会话ID
            breakpoint_id: 断点ID

        Returns:
            分析结果
        """
        try:
            breakpoint = self.breakpoints.get(breakpoint_id)
            if not breakpoint:
                return {"success": False, "error": "断点不存在"}

            # 更新命中计数
            breakpoint.hit_count += 1

            # 收集上下文信息
            context = await self._collect_breakpoint_context(session_id, breakpoint)

            # 执行特定的调试命令
            debug_data = await self._execute_debug_commands(session_id, breakpoint)

            # AI分析（如果可用）
            ai_analysis = None
            if self.gdb_manager.ai_assistant:
                ai_analysis = await self._analyze_with_ai(breakpoint, context, debug_data)

            # 创建命中记录
            hit_record = BreakpointHit(
                hit_id=str(uuid.uuid4()),
                breakpoint_id=breakpoint_id,
                context=context,
                analysis_result={
                    "debug_data": debug_data,
                    "ai_analysis": ai_analysis,
                    "vulnerability_indicators": self._detect_vulnerability_indicators(
                        breakpoint, context, debug_data
                    ),
                },
            )

            self.hit_history.append(hit_record)

            # 限制历史记录数量
            if len(self.hit_history) > 1000:
                self.hit_history = self.hit_history[-500:]

            result = {
                "success": True,
                "breakpoint_id": breakpoint_id,
                "hit_count": breakpoint.hit_count,
                "vulnerability_type": breakpoint.vulnerability_type.value,
                "context": context,
                "debug_data": debug_data,
                "ai_analysis": ai_analysis,
                "recommendations": self._generate_recommendations(breakpoint, hit_record),
            }

            logger.info(f"断点分析完成: {breakpoint_id}")
            return result

        except Exception as e:
            logger.error(f"断点分析失败: {e}")
            return {"success": False, "error": str(e)}

    async def _collect_breakpoint_context(
        self, session_id: str, breakpoint: SmartBreakpoint
    ) -> Dict[str, Any]:
        """收集断点上下文信息"""
        context = {}

        basic_commands = [
            ("info registers", "registers"),
            ("bt", "backtrace"),
            ("info frame", "frame"),
            ("info locals", "local_variables"),
        ]

        for cmd, key in basic_commands:
            try:
                result = await self.gdb_manager.execute_gdb_command(session_id, cmd, timeout=5.0)
                if result.get("success"):
                    context[key] = result["response"]
            except Exception as e:
                context[key] = f"Error: {e}"

        return context

    async def _execute_debug_commands(
        self, session_id: str, breakpoint: SmartBreakpoint
    ) -> Dict[str, Any]:
        """执行特定的调试命令"""
        debug_data = {}

        # 获取漏洞类型特定的命令
        commands = breakpoint.context_data.get("gdb_commands", [])

        for cmd in commands:
            try:
                result = await self.gdb_manager.execute_gdb_command(session_id, cmd, timeout=5.0)
                if result.get("success"):
                    debug_data[cmd] = result["response"]
            except Exception as e:
                debug_data[cmd] = f"Error: {e}"

        return debug_data

    async def _analyze_with_ai(
        self, breakpoint: SmartBreakpoint, context: Dict[str, Any], debug_data: Dict[str, Any]
    ) -> Optional[Dict[str, Any]]:
        """使用AI分析断点命中"""
        try:
            analysis_request = {
                "breakpoint_info": {
                    "type": breakpoint.bp_type.value,
                    "location": breakpoint.location,
                    "vulnerability_type": breakpoint.vulnerability_type.value,
                    "reason": breakpoint.reason,
                },
                "context": context,
                "debug_data": debug_data,
                "task": "analyze_breakpoint_hit",
            }

            ai_result = await self.gdb_manager.ai_assistant.analyze_breakpoint_context(
                analysis_request
            )

            return ai_result

        except Exception as e:
            logger.warning(f"AI断点分析失败: {e}")
            return None

    def _detect_vulnerability_indicators(
        self, breakpoint: SmartBreakpoint, context: Dict[str, Any], debug_data: Dict[str, Any]
    ) -> List[Dict[str, Any]]:
        """检测漏洞指标"""
        indicators = []

        # 基于漏洞类型的检测规则
        vuln_type = breakpoint.vulnerability_type

        if vuln_type == VulnerabilityType.BUFFER_OVERFLOW:
            indicators.extend(self._check_buffer_overflow_indicators(context, debug_data))
        elif vuln_type == VulnerabilityType.NULL_POINTER:
            indicators.extend(self._check_null_pointer_indicators(context, debug_data))
        elif vuln_type == VulnerabilityType.FORMAT_STRING:
            indicators.extend(self._check_format_string_indicators(context, debug_data))

        return indicators

    def _check_buffer_overflow_indicators(
        self, context: Dict[str, Any], debug_data: Dict[str, Any]
    ) -> List[Dict[str, Any]]:
        """检查缓冲区溢出指标"""
        indicators = []

        # 检查栈信息
        frame_info = context.get("frame", "")
        if "stack" in frame_info.lower() or "overflow" in frame_info.lower():
            indicators.append(
                {"type": "stack_anomaly", "severity": "medium", "description": "检测到栈异常信息"}
            )

        # 检查寄存器状态
        registers = context.get("registers", "")
        if "0x41414141" in registers or "AAAA" in registers:
            indicators.append(
                {
                    "type": "buffer_overflow_pattern",
                    "severity": "high",
                    "description": "检测到典型的缓冲区溢出模式",
                }
            )

        return indicators

    def _check_null_pointer_indicators(
        self, context: Dict[str, Any], debug_data: Dict[str, Any]
    ) -> List[Dict[str, Any]]:
        """检查空指针指标"""
        indicators = []

        registers = context.get("registers", "")
        if "0x0" in registers or "NULL" in registers:
            indicators.append(
                {"type": "null_pointer", "severity": "medium", "description": "检测到空指针访问"}
            )

        return indicators

    def _check_format_string_indicators(
        self, context: Dict[str, Any], debug_data: Dict[str, Any]
    ) -> List[Dict[str, Any]]:
        """检查格式字符串指标"""
        indicators = []

        # 检查局部变量中的格式字符串
        locals_info = context.get("local_variables", "")
        if "%n" in locals_info or "%x" in locals_info:
            indicators.append(
                {
                    "type": "format_string_vulnerability",
                    "severity": "high",
                    "description": "检测到危险的格式字符串",
                }
            )

        return indicators

    def _generate_recommendations(
        self, breakpoint: SmartBreakpoint, hit_record: BreakpointHit
    ) -> List[str]:
        """生成调试建议"""
        recommendations = []

        # 基础建议
        recommendations.append(f"检查{breakpoint.location}函数的输入验证")
        recommendations.append("分析调用栈查找漏洞触发点")

        # 基于漏洞类型的建议
        vuln_type = breakpoint.vulnerability_type
        if vuln_type == VulnerabilityType.BUFFER_OVERFLOW:
            recommendations.extend(
                ["检查缓冲区大小和边界条件", "分析输入数据的长度和内容", "验证内存布局和栈保护"]
            )
        elif vuln_type == VulnerabilityType.NULL_POINTER:
            recommendations.extend(["检查指针初始化和验证", "分析内存分配和释放逻辑"])

        # 基于AI分析的建议
        ai_analysis = hit_record.analysis_result.get("ai_analysis")
        if ai_analysis and ai_analysis.get("recommendations"):
            recommendations.extend(ai_analysis["recommendations"])

        return recommendations

    def get_breakpoint_stats(self) -> Dict[str, Any]:
        """获取断点统计信息"""
        total_breakpoints = len(self.breakpoints)
        active_breakpoints = len([bp for bp in self.breakpoints.values() if bp.is_active])
        total_hits = sum(bp.hit_count for bp in self.breakpoints.values())

        vuln_type_counts = {}
        for bp in self.breakpoints.values():
            vuln_type = bp.vulnerability_type.value
            vuln_type_counts[vuln_type] = vuln_type_counts.get(vuln_type, 0) + 1

        return {
            "total_breakpoints": total_breakpoints,
            "active_breakpoints": active_breakpoints,
            "total_hits": total_hits,
            "hit_history_count": len(self.hit_history),
            "vulnerability_type_distribution": vuln_type_counts,
        }
