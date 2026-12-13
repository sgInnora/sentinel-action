"""
AI调试助手
==========

提供AI增强的调试分析功能，包括崩溃分析、调试策略建议和漏洞识别。

主要功能:
- 崩溃上下文AI分析
- 智能调试策略生成
- 断点位置建议
- 漏洞模式识别
"""

import asyncio
import json
import logging
from dataclasses import dataclass
from datetime import datetime
from typing import Any, Dict, List, Optional


logger = logging.getLogger(__name__)


@dataclass
class AIAnalysisRequest:
    """AI分析请求"""

    task_type: str
    context: Dict[str, Any]
    binary_info: Optional[Dict[str, Any]] = None
    timestamp: datetime = None

    def __post_init__(self) -> None:
        if self.timestamp is None:
            self.timestamp = datetime.now()


@dataclass
class AIAnalysisResult:
    """AI分析结果"""

    success: bool
    task_type: str
    analysis: Dict[str, Any]
    confidence: float = 0.0
    recommendations: List[str] = None
    timestamp: datetime = None

    def __post_init__(self) -> None:
        if self.timestamp is None:
            self.timestamp = datetime.now()
        if self.recommendations is None:
            self.recommendations = []


class AIDebuggingAssistant:
    """AI调试助手"""

    def __init__(self, ai_service: Optional[Any] = None) -> None:
        """
        初始化AI调试助手

        Args:
            ai_service: AI服务实例
        """
        self.ai_service = ai_service
        self.analysis_history = []

        # AI分析模板
        self.analysis_templates = {
            "crash_analysis": self._get_crash_analysis_template(),
            "breakpoint_suggestion": self._get_breakpoint_suggestion_template(),
            "vulnerability_identification": self._get_vulnerability_identification_template(),
            "debugging_strategy": self._get_debugging_strategy_template(),
        }

        # 知识库
        self.vulnerability_knowledge = self._load_vulnerability_knowledge()
        self.debugging_patterns = self._load_debugging_patterns()

        logger.info("AI调试助手初始化完成")

    async def analyze_crash_context(self, crash_context: Dict[str, Any]) -> Dict[str, Any]:
        """
        分析崩溃上下文

        Args:
            crash_context: 崩溃上下文信息

        Returns:
            AI分析结果
        """
        try:
            # 构建分析请求
            request = AIAnalysisRequest(task_type="crash_analysis", context=crash_context)

            # 预处理上下文信息
            processed_context = self._preprocess_crash_context(crash_context)

            # 执行AI分析
            if self.ai_service:
                ai_result = await self._analyze_with_ai_service(request, processed_context)
            else:
                ai_result = await self._analyze_with_heuristics(request, processed_context)

            # 后处理结果
            final_result = self._postprocess_crash_analysis(ai_result, crash_context)

            # 记录分析历史
            self.analysis_history.append(
                {
                    "type": "crash_analysis",
                    "timestamp": datetime.now().isoformat(),
                    "success": final_result.get("success", False),
                }
            )

            logger.info("崩溃上下文AI分析完成")
            return final_result

        except Exception as e:
            logger.error(f"崩溃上下文分析失败: {e}")
            return {"success": False, "error": str(e), "timestamp": datetime.now().isoformat()}

    def _preprocess_crash_context(self, context: Dict[str, Any]) -> Dict[str, Any]:
        """预处理崩溃上下文"""
        processed = {
            "crash_type": "unknown",
            "key_indicators": [],
            "register_analysis": {},
            "stack_analysis": {},
            "memory_analysis": {},
        }

        # 分析寄存器信息
        register_info = context.get("register_info", "")
        if register_info:
            processed["register_analysis"] = self._analyze_registers(register_info)

        # 分析调用栈
        backtrace = context.get("backtrace", "")
        if backtrace:
            processed["stack_analysis"] = self._analyze_backtrace(backtrace)

        # 分析内存转储
        stack_dump = context.get("stack_dump", "")
        if stack_dump:
            processed["memory_analysis"] = self._analyze_memory_dump(stack_dump)

        # 识别崩溃类型
        processed["crash_type"] = self._identify_crash_type(context)

        return processed

    def _analyze_registers(self, register_info: str) -> Dict[str, Any]:
        """分析寄存器信息"""
        analysis = {
            "suspicious_values": [],
            "null_pointers": [],
            "overflow_indicators": [],
            "control_flow_indicators": [],
        }

        lines = register_info.split("\n")
        for line in lines:
            line = line.strip().lower()

            # 检查空指针
            if "0x0" in line or "null" in line:
                analysis["null_pointers"].append(line)

            # 检查溢出指标
            if "0x41414141" in line or "aaaa" in line:
                analysis["overflow_indicators"].append(line)

            # 检查异常地址
            if any(pattern in line for pattern in ["0xffffffff", "0xdeadbeef", "0xcafebabe"]):
                analysis["suspicious_values"].append(line)

        return analysis

    def _analyze_backtrace(self, backtrace: str) -> Dict[str, Any]:
        """分析调用栈"""
        analysis = {
            "stack_depth": 0,
            "crash_location": None,
            "vulnerable_functions": [],
            "library_functions": [],
            "user_functions": [],
        }

        lines = backtrace.split("\n")
        analysis["stack_depth"] = len([l for l in lines if l.strip().startswith("#")])

        # 识别崩溃位置（通常是第一个栈帧）
        for line in lines:
            if line.strip().startswith("#0"):
                analysis["crash_location"] = line.strip()
                break

        # 识别危险函数
        dangerous_functions = ["strcpy", "strcat", "sprintf", "gets", "scanf"]
        for line in lines:
            for func in dangerous_functions:
                if func in line:
                    analysis["vulnerable_functions"].append(
                        {"function": func, "frame": line.strip()}
                    )

        return analysis

    def _analyze_memory_dump(self, memory_dump: str) -> Dict[str, Any]:
        """分析内存转储"""
        analysis = {"patterns": [], "suspicious_data": [], "string_data": []}

        lines = memory_dump.split("\n")
        for line in lines:
            # 检查重复模式
            if "aaaa" in line.lower() or "41414141" in line:
                analysis["patterns"].append(
                    {"type": "buffer_overflow_pattern", "data": line.strip()}
                )

            # 检查可打印字符串
            if any(c.isalpha() for c in line):
                analysis["string_data"].append(line.strip())

        return analysis

    def _identify_crash_type(self, context: Dict[str, Any]) -> str:
        """识别崩溃类型"""
        # 基于上下文信息推断崩溃类型
        register_info = context.get("register_info", "").lower()
        backtrace = context.get("backtrace", "").lower()

        # 空指针解引用
        if any(indicator in register_info for indicator in ["0x0", "null", "segmentation"]):
            return "null_pointer_dereference"

        # 缓冲区溢出
        if any(indicator in register_info for indicator in ["0x41414141", "aaaa"]):
            return "buffer_overflow"

        # 栈溢出
        if "stack" in backtrace and "overflow" in backtrace:
            return "stack_overflow"

        # 堆损坏
        if any(func in backtrace for func in ["malloc", "free", "realloc"]):
            return "heap_corruption"

        return "unknown"

    async def _analyze_with_ai_service(
        self, request: AIAnalysisRequest, processed_context: Dict[str, Any]
    ) -> AIAnalysisResult:
        """使用AI服务进行分析"""
        try:
            # 构建AI提示
            prompt = self._build_analysis_prompt(request.task_type, processed_context)

            # 调用AI服务
            ai_response = await self.ai_service.analyze(
                prompt, {"model": "claude-3-opus", "temperature": 0.1, "max_tokens": 2000}
            )

            # 解析AI响应
            analysis_result = self._parse_ai_response(ai_response)

            return AIAnalysisResult(
                success=True,
                task_type=request.task_type,
                analysis=analysis_result,
                confidence=analysis_result.get("confidence", 0.8),
            )

        except Exception as e:
            logger.error(f"AI服务分析失败: {e}")
            return AIAnalysisResult(
                success=False,
                task_type=request.task_type,
                analysis={"error": str(e)},
                confidence=0.0,
            )

    async def _analyze_with_heuristics(
        self, request: AIAnalysisRequest, processed_context: Dict[str, Any]
    ) -> AIAnalysisResult:
        """使用启发式规则进行分析"""
        try:
            analysis = {
                "crash_type": processed_context.get("crash_type", "unknown"),
                "root_cause": "需要进一步分析",
                "exploitation_potential": "medium",
                "severity": "medium",
            }

            # 基于崩溃类型的分析
            crash_type = processed_context.get("crash_type", "unknown")

            if crash_type == "buffer_overflow":
                analysis.update(
                    {
                        "root_cause": "缓冲区边界检查不足",
                        "exploitation_potential": "high",
                        "severity": "high",
                        "attack_vector": "通过构造特定输入触发缓冲区溢出",
                        "mitigation": ["实施输入长度验证", "使用安全的字符串函数", "启用栈保护"],
                    }
                )

            elif crash_type == "null_pointer_dereference":
                analysis.update(
                    {
                        "root_cause": "空指针解引用",
                        "exploitation_potential": "low",
                        "severity": "medium",
                        "attack_vector": "通过构造空指针条件触发崩溃",
                        "mitigation": [
                            "添加指针有效性检查",
                            "初始化所有指针",
                            "使用安全的指针操作",
                        ],
                    }
                )

            elif crash_type == "heap_corruption":
                analysis.update(
                    {
                        "root_cause": "堆内存管理错误",
                        "exploitation_potential": "high",
                        "severity": "high",
                        "attack_vector": "通过内存分配/释放触发堆损坏",
                        "mitigation": ["检查内存分配逻辑", "避免双重释放", "使用内存安全工具"],
                    }
                )

            return AIAnalysisResult(
                success=True, task_type=request.task_type, analysis=analysis, confidence=0.7
            )

        except Exception as e:
            logger.error(f"启发式分析失败: {e}")
            return AIAnalysisResult(
                success=False,
                task_type=request.task_type,
                analysis={"error": str(e)},
                confidence=0.0,
            )

    def _build_analysis_prompt(self, task_type: str, context: Dict[str, Any]) -> str:
        """构建AI分析提示"""
        template = self.analysis_templates.get(task_type, "")

        if task_type == "crash_analysis":
            return template.format(
                crash_type=context.get("crash_type", "unknown"),
                register_analysis=json.dumps(context.get("register_analysis", {}), indent=2),
                stack_analysis=json.dumps(context.get("stack_analysis", {}), indent=2),
                memory_analysis=json.dumps(context.get("memory_analysis", {}), indent=2),
            )

        return template

    def _parse_ai_response(self, ai_response: str) -> Dict[str, Any]:
        """解析AI响应"""
        try:
            # 尝试解析JSON响应
            if ai_response.strip().startswith("{"):
                return json.loads(ai_response)

            # 解析结构化文本响应
            analysis = {"raw_response": ai_response, "parsed_sections": {}}

            # 简单的关键词提取
            lines = ai_response.split("\n")
            for line in lines:
                if ":" in line:
                    key, value = line.split(":", 1)
                    analysis["parsed_sections"][key.strip()] = value.strip()

            return analysis

        except Exception as e:
            logger.warning(f"解析AI响应失败: {e}")
            return {"raw_response": ai_response, "parse_error": str(e)}

    def _postprocess_crash_analysis(
        self, ai_result: AIAnalysisResult, original_context: Dict[str, Any]
    ) -> Dict[str, Any]:
        """后处理崩溃分析结果"""
        result = {
            "success": ai_result.success,
            "timestamp": ai_result.timestamp.isoformat(),
            "confidence": ai_result.confidence,
        }

        if ai_result.success:
            analysis = ai_result.analysis

            result.update(
                {
                    "crash_type": analysis.get("crash_type", "unknown"),
                    "root_cause": analysis.get("root_cause", "需要进一步分析"),
                    "exploitation_potential": analysis.get("exploitation_potential", "unknown"),
                    "severity": analysis.get("severity", "medium"),
                    "attack_vector": analysis.get("attack_vector", ""),
                    "mitigation": analysis.get("mitigation", []),
                    "debugging_strategy": self._generate_debugging_strategy(analysis),
                    "next_steps": self._generate_next_steps(analysis),
                    "recommendations": self._generate_recommendations(analysis),
                }
            )
        else:
            result["error"] = ai_result.analysis.get("error", "分析失败")

        return result

    def _generate_debugging_strategy(self, analysis: Dict[str, Any]) -> List[str]:
        """生成调试策略"""
        crash_type = analysis.get("crash_type", "unknown")

        strategies = {
            "buffer_overflow": [
                "检查输入数据的长度和内容",
                "分析缓冲区的大小和使用方式",
                "设置函数入口和出口断点",
                "监控栈指针和基指针的变化",
            ],
            "null_pointer_dereference": [
                "追踪指针的初始化和赋值",
                "检查条件分支中的指针使用",
                "分析函数返回值的处理",
                "验证指针传递的参数",
            ],
            "heap_corruption": [
                "分析内存分配和释放的对应关系",
                "检查是否存在双重释放",
                "监控堆块的元数据",
                "追踪内存操作的时序",
            ],
        }

        return strategies.get(
            crash_type,
            [
                "收集更多的调试信息",
                "分析程序的执行流程",
                "检查输入数据和环境变量",
                "使用内存调试工具进行深度分析",
            ],
        )

    def _generate_next_steps(self, analysis: Dict[str, Any]) -> List[str]:
        """生成下一步操作建议"""
        return [
            "继续执行程序以收集更多信息",
            "设置相关函数的断点进行深入分析",
            "检查程序的输入数据和配置",
            "使用内存分析工具进行验证",
            "查看相关的源代码和文档",
        ]

    def _generate_recommendations(self, analysis: Dict[str, Any]) -> List[str]:
        """生成修复建议"""
        crash_type = analysis.get("crash_type", "unknown")

        recommendations = {
            "buffer_overflow": [
                "使用安全的字符串函数（如strncpy、snprintf）",
                "实施严格的输入长度验证",
                "启用编译器的栈保护功能",
                "考虑使用内存安全的编程语言",
            ],
            "null_pointer_dereference": [
                "在使用指针前进行有效性检查",
                "初始化所有指针变量",
                "使用智能指针或RAII模式",
                "添加断言验证指针状态",
            ],
            "heap_corruption": [
                "检查内存分配和释放的配对",
                "避免使用已释放的内存",
                "使用内存调试工具检测泄漏",
                "考虑使用垃圾回收机制",
            ],
        }

        return recommendations.get(
            crash_type,
            [
                "进行全面的代码审查",
                "使用静态分析工具检测潜在问题",
                "增加单元测试覆盖率",
                "实施持续的安全测试",
            ],
        )

    async def suggest_breakpoint_locations(
        self, analysis_request: Dict[str, Any]
    ) -> Dict[str, Any]:
        """建议断点位置"""
        try:
            binary_info = analysis_request.get("binary_info", {})
            vulnerability_types = analysis_request.get("vulnerability_types", [])

            suggestions = []

            # 基于漏洞类型建议断点
            for vuln_type in vulnerability_types:
                vuln_suggestions = self._get_vulnerability_specific_breakpoints(
                    vuln_type, binary_info
                )
                suggestions.extend(vuln_suggestions)

            # 通用关键函数断点
            general_suggestions = self._get_general_breakpoint_suggestions(binary_info)
            suggestions.extend(general_suggestions)

            result = {
                "success": True,
                "suggestions": suggestions,
                "total_suggestions": len(suggestions),
                "timestamp": datetime.now().isoformat(),
            }

            logger.info(f"断点建议生成完成: {len(suggestions)}个建议")
            return result

        except Exception as e:
            logger.error(f"断点建议生成失败: {e}")
            return {"success": False, "error": str(e)}

    def _get_vulnerability_specific_breakpoints(
        self, vuln_type: str, binary_info: Dict[str, Any]
    ) -> List[Dict[str, Any]]:
        """获取特定漏洞类型的断点建议"""
        suggestions = []

        vuln_patterns = {
            "buffer_overflow": {
                "functions": ["strcpy", "strcat", "sprintf", "gets"],
                "patterns": ["buffer", "copy", "input"],
                "confidence": 0.8,
            },
            "null_pointer": {
                "functions": ["malloc", "calloc", "realloc"],
                "patterns": ["alloc", "pointer", "null"],
                "confidence": 0.7,
            },
            "format_string": {
                "functions": ["printf", "fprintf", "sprintf"],
                "patterns": ["format", "print"],
                "confidence": 0.8,
            },
        }

        pattern = vuln_patterns.get(vuln_type, {})
        target_functions = pattern.get("functions", [])
        confidence = pattern.get("confidence", 0.5)

        for func in target_functions:
            suggestions.append(
                {
                    "location": func,
                    "vulnerability_type": vuln_type,
                    "reason": f"监控{vuln_type}相关的{func}函数",
                    "confidence": confidence,
                    "commands": ["info args", "info locals", "bt"],
                }
            )

        return suggestions

    def _get_general_breakpoint_suggestions(
        self, binary_info: Dict[str, Any]
    ) -> List[Dict[str, Any]]:
        """获取通用断点建议"""
        suggestions = []

        # 通用关键函数
        key_functions = ["main", "exit", "abort", "signal"]

        for func in key_functions:
            suggestions.append(
                {
                    "location": func,
                    "vulnerability_type": "general",
                    "reason": f"监控关键函数{func}",
                    "confidence": 0.6,
                    "commands": ["info registers", "bt"],
                }
            )

        return suggestions

    async def analyze_breakpoint_context(self, analysis_request: Dict[str, Any]) -> Dict[str, Any]:
        """分析断点上下文"""
        try:
            breakpoint_info = analysis_request.get("breakpoint_info", {})
            context = analysis_request.get("context", {})
            debug_data = analysis_request.get("debug_data", {})

            analysis = {
                "breakpoint_analysis": self._analyze_breakpoint_info(breakpoint_info),
                "context_analysis": self._analyze_execution_context(context),
                "vulnerability_assessment": self._assess_vulnerability_indicators(
                    breakpoint_info, context, debug_data
                ),
                "recommendations": [],
            }

            # 生成分析建议
            analysis["recommendations"] = self._generate_breakpoint_recommendations(analysis)

            result = {
                "success": True,
                "analysis": analysis,
                "confidence": 0.7,
                "timestamp": datetime.now().isoformat(),
            }

            logger.info("断点上下文分析完成")
            return result

        except Exception as e:
            logger.error(f"断点上下文分析失败: {e}")
            return {"success": False, "error": str(e)}

    def _analyze_breakpoint_info(self, breakpoint_info: Dict[str, Any]) -> Dict[str, Any]:
        """分析断点信息"""
        return {
            "location": breakpoint_info.get("location", "unknown"),
            "type": breakpoint_info.get("type", "unknown"),
            "vulnerability_context": breakpoint_info.get("vulnerability_type", "unknown"),
            "hit_frequency": "需要运行时统计",
        }

    def _analyze_execution_context(self, context: Dict[str, Any]) -> Dict[str, Any]:
        """分析执行上下文"""
        return {
            "register_state": "需要寄存器分析",
            "stack_state": "需要栈分析",
            "memory_state": "需要内存分析",
            "call_stack_depth": len(context.get("backtrace", "").split("\n")),
        }

    def _assess_vulnerability_indicators(
        self, breakpoint_info: Dict[str, Any], context: Dict[str, Any], debug_data: Dict[str, Any]
    ) -> Dict[str, Any]:
        """评估漏洞指标"""
        return {
            "risk_level": "medium",
            "indicators_found": [],
            "confidence": 0.5,
            "requires_investigation": True,
        }

    def _generate_breakpoint_recommendations(self, analysis: Dict[str, Any]) -> List[str]:
        """生成断点分析建议"""
        return [
            "继续执行程序观察后续行为",
            "检查函数参数和返回值",
            "分析内存状态和数据流",
            "设置额外的监控点",
        ]

    def _get_crash_analysis_template(self) -> str:
        """获取崩溃分析模板"""
        return """
分析以下程序崩溃信息，提供详细的技术分析：

崩溃类型: {crash_type}

寄存器分析:
{register_analysis}

调用栈分析:
{stack_analysis}

内存分析:
{memory_analysis}

请提供以下信息：
1. 崩溃的根本原因
2. 漏洞利用的可能性
3. 安全风险等级
4. 修复建议
5. 调试策略
"""

    def _get_breakpoint_suggestion_template(self) -> str:
        """获取断点建议模板"""
        return "基于二进制信息和漏洞类型，建议最有效的断点位置"

    def _get_vulnerability_identification_template(self) -> str:
        """获取漏洞识别模板"""
        return "分析调试信息，识别潜在的安全漏洞"

    def _get_debugging_strategy_template(self) -> str:
        """获取调试策略模板"""
        return "基于程序特性和目标，制定最佳的调试策略"

    def _load_vulnerability_knowledge(self) -> Dict[str, Any]:
        """加载漏洞知识库"""
        return {
            "buffer_overflow": {
                "description": "缓冲区溢出漏洞",
                "common_functions": ["strcpy", "strcat", "sprintf", "gets"],
                "indicators": ["stack_corruption", "return_address_overwrite"],
                "mitigation": ["input_validation", "safe_functions", "stack_protection"],
            },
            "null_pointer": {
                "description": "空指针解引用",
                "common_functions": ["malloc", "calloc", "free"],
                "indicators": ["null_dereference", "segmentation_fault"],
                "mitigation": ["pointer_validation", "initialization", "error_handling"],
            },
        }

    def _load_debugging_patterns(self) -> Dict[str, Any]:
        """加载调试模式"""
        return {
            "memory_corruption": {
                "strategy": ["heap_analysis", "stack_analysis", "memory_tracking"],
                "tools": ["valgrind", "asan", "gdb"],
            },
            "control_flow": {
                "strategy": ["execution_tracing", "branch_analysis", "call_graph"],
                "tools": ["gdb", "pin", "intel_pt"],
            },
        }

    def get_assistant_stats(self) -> Dict[str, Any]:
        """获取助手统计信息"""
        return {
            "analysis_history_count": len(self.analysis_history),
            "ai_service_available": self.ai_service is not None,
            "knowledge_base_entries": len(self.vulnerability_knowledge),
            "debugging_patterns": len(self.debugging_patterns),
        }
