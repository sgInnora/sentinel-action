"""
学习管理器
--------

负责协调AI分析系统的学习过程，整合样本管理、反馈循环和模型调整。
作为AI分析系统的核心学习组件。
"""

import json
import logging
import os
import random
import subprocess
import tempfile
import time
from datetime import datetime
from enum import Enum
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

from .feedback_loop import FeedbackSentiment, FeedbackSource, LearningFeedbackLoop

# 导入相关组件
from .samples.sample_manager import SampleManager


# 配置日志
logger = logging.getLogger(__name__)


class LearningMode(Enum):
    """学习模式"""

    PASSIVE = "passive"  # 被动学习（仅基于反馈）
    ACTIVE = "active"  # 主动学习（主动搜索和改进）
    HYBRID = "hybrid"  # 混合模式（结合被动和主动）


class LearningManager:
    """
    Learning Manager, coordinates the learning process of the AI analysis system
    """

    def __init__(
        self,
        data_dir: str = None,
        model_base_dir: str = None,
        claude_api_key: Optional[str] = None,
        claude_model: str = "claude-3.5-sonnet-20240620",
        ollama_base_url: str = "http://localhost:11434",
        ollama_model: str = "qwen2.5-coder",
        learning_mode: LearningMode = LearningMode.HYBRID,
        enable_model_tuning: bool = True,
        tuning_interval_days: float = 1.0,
    ):
        """
        初始化学习管理器

        Args:
            data_dir: 数据目录
            model_base_dir: 模型基础目录
            claude_api_key: Claude API密钥
            claude_model: Claude模型名称
            ollama_base_url: Ollama API基础URL
            ollama_model: Ollama模型名称
            learning_mode: 学习模式
            enable_model_tuning: 是否启用模型微调
            tuning_interval_days: 微调间隔（天）
        """
        # 设置数据目录
        self.data_dir = data_dir or os.path.join(os.getenv("DATA_DIR", "data"), "learning")

        # 设置模型目录
        self.model_base_dir = model_base_dir or os.path.join(
            os.getenv("MODEL_DIR", "models"), "ollama"
        )

        # 确保目录存在
        os.makedirs(self.data_dir, exist_ok=True)
        os.makedirs(self.model_base_dir, exist_ok=True)

        # 配置
        self.claude_api_key = claude_api_key
        self.claude_model = claude_model
        self.ollama_base_url = ollama_base_url
        self.ollama_model = ollama_model
        self.learning_mode = learning_mode
        self.enable_model_tuning = enable_model_tuning
        self.tuning_interval_seconds = tuning_interval_days * 24 * 60 * 60

        # 创建组件
        self.sample_manager = SampleManager(samples_dir=os.path.join(self.data_dir, "samples"))

        self.feedback_loop = LearningFeedbackLoop(
            feedback_dir=os.path.join(self.data_dir, "feedback"),
            enable_active_learning=learning_mode != LearningMode.PASSIVE,
        )

        # 状态跟踪
        self.last_model_tuning_time = self._load_last_tuning_time()
        self.cumulative_learning_cycles = 0
        self.tuning_in_progress = False

        # 学习历史
        self.learning_history_file = os.path.join(self.data_dir, "learning_history.jsonl")

        logger.info(
            f"学习管理器初始化完成，学习模式: {learning_mode.value}, 模型微调: {'启用' if enable_model_tuning else '禁用'}"
        )

    def analyze_and_learn(
        self,
        gdb_output: str,
        context: Dict[str, Any],
        claude_client: Optional[Any] = None,
        ollama_client: Optional[Any] = None,
    ) -> Dict[str, Any]:
        """
        分析输出并学习

        Args:
            gdb_output: GDB输出
            context: 上下文
            claude_client: Claude客户端（可选）
            ollama_client: Ollama客户端（可选）

        Returns:
            分析结果
        """
        # 验证输入
        if not gdb_output:
            return {"error": "无GDB输出", "success": False}

        # 检查是否有Claude客户端和API密钥
        has_claude = claude_client is not None or self.claude_api_key is not None

        # 检查是否有Ollama客户端或URL
        has_ollama = ollama_client is not None or self.ollama_base_url is not None

        # 确保至少有一个模型可用
        if not has_claude and not has_ollama:
            return {"error": "无可用的分析模型", "success": False}

        # 生成分析ID
        analysis_id = f"analysis_{int(time.time())}_{random.randint(1000, 9999)}"

        try:
            # 记录分析开始时间
            start_time = time.time()

            # 根据学习模式确定分析策略
            analysis_result = None
            claude_result = None
            ollama_result = None

            # 如果有Claude，总是尝试使用Claude（作为高质量参考）
            if has_claude:
                claude_result = self._analyze_with_claude(gdb_output, context, claude_client)

            # 如果有Ollama，使用Ollama分析
            if has_ollama:
                ollama_result = self._analyze_with_ollama(gdb_output, context, ollama_client)

            # 根据学习模式判断使用哪个结果
            if self.learning_mode == LearningMode.HYBRID:
                # 混合模式：如果有Claude结果则使用，否则使用Ollama结果
                analysis_result = (
                    claude_result
                    if claude_result and claude_result.get("success", False)
                    else ollama_result
                )

                # 如果两者都有结果，进行比较和学习
                if claude_result and ollama_result:
                    comparison = self.feedback_loop.compare_analyses(
                        gdb_output, context, claude_result, ollama_result
                    )

                    # 记录比较结果
                    self._log_learning_event(
                        {
                            "event": "model_comparison",
                            "analysis_id": analysis_id,
                            "comparison": comparison,
                            "timestamp": datetime.now().isoformat(),
                        }
                    )

            elif self.learning_mode == LearningMode.ACTIVE:
                # 主动学习模式：总是使用Ollama，并与Claude比较（如果有）
                analysis_result = ollama_result

                if claude_result and ollama_result:
                    comparison = self.feedback_loop.compare_analyses(
                        gdb_output, context, claude_result, ollama_result
                    )

                    # 记录比较结果
                    self._log_learning_event(
                        {
                            "event": "model_comparison",
                            "analysis_id": analysis_id,
                            "comparison": comparison,
                            "timestamp": datetime.now().isoformat(),
                        }
                    )

            else:  # PASSIVE模式
                # 被动学习模式：优先使用Ollama，但如果失败则回退到Claude
                analysis_result = (
                    ollama_result
                    if ollama_result and ollama_result.get("success", False)
                    else claude_result
                )

            # 如果没有结果，返回错误
            if not analysis_result:
                return {"error": "所有模型分析失败", "success": False, "analysis_id": analysis_id}

            # 记录分析完成时间
            total_time = time.time() - start_time

            # 合并结果
            final_result = {
                **analysis_result,
                "analysis_id": analysis_id,
                "total_time_seconds": round(total_time, 2),
                "timestamp": datetime.now().isoformat(),
                "success": True,
            }

            # 检查是否需要微调
            self._check_model_tuning()

            return final_result

        except Exception as e:
            logger.error(f"分析和学习过程发生错误: {e}")
            return {"error": str(e), "success": False, "analysis_id": analysis_id}

    def analyze_output(
        self,
        gdb_output: str,
        context: Dict[str, Any],
        use_claude: bool = False,
        claude_client: Optional[Any] = None,
        ollama_client: Optional[Any] = None,
    ) -> Dict[str, Any]:
        """
        纯分析输出，不添加学习

        Args:
            gdb_output: GDB输出
            context: 上下文
            use_claude: 是否使用Claude
            claude_client: Claude客户端（可选）
            ollama_client: Ollama客户端（可选）

        Returns:
            分析结果
        """
        # 验证输入
        if not gdb_output:
            return {"error": "无GDB输出", "success": False}

        # 生成分析ID
        analysis_id = f"analysis_{int(time.time())}_{random.randint(1000, 9999)}"

        try:
            # 记录分析开始时间
            start_time = time.time()

            # 根据参数确定使用哪个模型
            if use_claude and (claude_client is not None or self.claude_api_key is not None):
                analysis_result = self._analyze_with_claude(gdb_output, context, claude_client)
            else:
                analysis_result = self._analyze_with_ollama(gdb_output, context, ollama_client)

            # 如果没有结果，返回错误
            if not analysis_result:
                return {"error": "模型分析失败", "success": False, "analysis_id": analysis_id}

            # 记录分析完成时间
            total_time = time.time() - start_time

            # 合并结果
            final_result = {
                **analysis_result,
                "analysis_id": analysis_id,
                "total_time_seconds": round(total_time, 2),
                "timestamp": datetime.now().isoformat(),
                "success": True,
            }

            return final_result

        except Exception as e:
            logger.error(f"分析输出过程发生错误: {e}")
            return {"error": str(e), "success": False, "analysis_id": analysis_id}

    def add_manual_example(
        self,
        gdb_output: str,
        context: Dict[str, Any],
        correct_analysis: Dict[str, Any],
        priority: float = 1.0,
    ) -> str:
        """
        添加手动示例

        Args:
            gdb_output: GDB输出
            context: 上下文
            correct_analysis: 正确的分析结果
            priority: 优先级（0.0-2.0）

        Returns:
            样本ID
        """
        # 确定类别
        category = "general"
        if "issue_type" in correct_analysis:
            issue_type = correct_analysis["issue_type"].lower()
            if issue_type in self.sample_manager.categories:
                category = issue_type

        # 添加元数据
        metadata = {
            "source": "manual",
            "added_at": datetime.now().isoformat(),
            "priority": priority,
            "context": context,
        }

        # 添加样本
        sample_id = self.sample_manager.add_sample(
            gdb_output=gdb_output, analysis=correct_analysis, category=category, metadata=metadata
        )

        # 记录学习事件
        self._log_learning_event(
            {
                "event": "manual_example_added",
                "sample_id": sample_id,
                "category": category,
                "priority": priority,
                "timestamp": datetime.now().isoformat(),
            }
        )

        return sample_id

    def provide_feedback(
        self,
        analysis_id: str,
        feedback: Dict[str, Any],
        source: FeedbackSource = FeedbackSource.USER,
    ) -> bool:
        """
        提供分析反馈

        Args:
            analysis_id: 分析ID
            feedback: 反馈内容
            source: 反馈来源

        Returns:
            是否成功
        """
        # 确定反馈类型
        feedback_type = None
        if "score" in feedback:
            score = feedback["score"]
            if score >= 0.7:
                feedback_type = FeedbackSentiment.POSITIVE
            elif score <= 0.3:
                feedback_type = FeedbackSentiment.NEGATIVE
            else:
                feedback_type = FeedbackSentiment.NEUTRAL

        # 添加反馈
        success = self.feedback_loop.add_feedback(
            analysis_id=analysis_id, feedback=feedback, source=source, feedback_type=feedback_type
        )

        # 记录学习事件
        if success:
            self._log_learning_event(
                {
                    "event": "feedback_provided",
                    "analysis_id": analysis_id,
                    "source": source.value,
                    "feedback_type": feedback_type.value if feedback_type else "unknown",
                    "timestamp": datetime.now().isoformat(),
                }
            )

        return success

    def fine_tune_from_history(self, sample_count: int = 20) -> bool:
        """
        从历史记录中微调模型

        Args:
            sample_count: 样本数量

        Returns:
            是否成功
        """
        if not self.enable_model_tuning:
            logger.warning("模型微调已禁用")
            return False

        if self.tuning_in_progress:
            logger.warning("微调已在进行中")
            return False

        try:
            # 标记微调开始
            self.tuning_in_progress = True

            # 导出微调样本
            training_file = self.sample_manager.export_for_fine_tuning(
                output_dir=os.path.join(self.data_dir, "training_batches"),
                sample_count=sample_count,
            )

            # 执行微调
            success = self._run_ollama_tuning(training_file)

            # 更新微调时间
            if success:
                self.last_model_tuning_time = time.time()
                self._save_last_tuning_time()
                self.cumulative_learning_cycles += 1

                # 记录学习事件
                self._log_learning_event(
                    {
                        "event": "model_fine_tuned",
                        "training_file": training_file,
                        "sample_count": sample_count,
                        "timestamp": datetime.now().isoformat(),
                    }
                )

            return success

        except Exception as e:
            logger.error(f"模型微调失败: {e}")
            return False

        finally:
            # 无论成功与否，标记微调结束
            self.tuning_in_progress = False

    def auto_improve_cycle(
        self, iterations: int = 3, samples_per_iteration: int = 5
    ) -> Dict[str, Any]:
        """
        自动改进周期

        Args:
            iterations: 迭代次数
            samples_per_iteration: 每次迭代的样本数量

        Returns:
            改进结果
        """
        if not self.enable_model_tuning:
            return {"success": False, "reason": "模型微调已禁用"}

        if self.tuning_in_progress:
            return {"success": False, "reason": "微调已在进行中"}

        # 记录开始时间
        start_time = time.time()

        # 结果跟踪
        results = {
            "iterations_completed": 0,
            "samples_processed": 0,
            "initial_score": 0.0,
            "final_score": 0.0,
            "tunings": [],
        }

        try:
            # 标记微调开始
            self.tuning_in_progress = True

            # 获取初始性能基准
            initial_stats = self.feedback_loop.get_learning_stats()
            results["initial_stats"] = initial_stats

            # 执行迭代
            for i in range(iterations):
                # 获取训练批次
                training_file = self.sample_manager.export_for_fine_tuning(
                    output_dir=os.path.join(self.data_dir, "training_batches"),
                    sample_count=samples_per_iteration,
                    name_prefix=f"improve_cycle_{i + 1}",
                )

                # 执行微调
                tuning_success = self._run_ollama_tuning(training_file)

                # 更新结果
                tuning_result = {
                    "iteration": i + 1,
                    "training_file": training_file,
                    "success": tuning_success,
                    "timestamp": datetime.now().isoformat(),
                }

                results["tunings"].append(tuning_result)
                results["iterations_completed"] = i + 1
                results["samples_processed"] += samples_per_iteration

                # 如果微调失败，中断循环
                if not tuning_success:
                    break

                # 小暂停，让模型加载
                time.sleep(5)

            # 获取最终性能基准
            final_stats = self.feedback_loop.get_learning_stats()
            results["final_stats"] = final_stats

            # 更新微调时间
            self.last_model_tuning_time = time.time()
            self._save_last_tuning_time()
            self.cumulative_learning_cycles += results["iterations_completed"]

            # 计算总时间
            total_time = time.time() - start_time
            results["total_time_seconds"] = round(total_time, 2)
            results["success"] = True

            # 记录学习事件
            self._log_learning_event(
                {
                    "event": "auto_improve_cycle",
                    "results": results,
                    "timestamp": datetime.now().isoformat(),
                }
            )

            return results

        except Exception as e:
            logger.error(f"自动改进周期失败: {e}")
            results["error"] = str(e)
            results["success"] = False
            return results

        finally:
            # 无论成功与否，标记微调结束
            self.tuning_in_progress = False

    def get_learning_status(self) -> Dict[str, Any]:
        """
        获取学习状态

        Returns:
            学习状态
        """
        # 获取样本和反馈统计
        sample_stats = self.sample_manager.list_samples()
        feedback_stats = self.feedback_loop.get_learning_stats()

        # 学习状态
        learning_status = {
            "mode": self.learning_mode.value,
            "model_tuning_enabled": self.enable_model_tuning,
            "tuning_in_progress": self.tuning_in_progress,
            "last_tuning_time": self.last_model_tuning_time,
            "seconds_since_last_tuning": time.time() - self.last_model_tuning_time,
            "cumulative_learning_cycles": self.cumulative_learning_cycles,
            "samples": {
                "total": len(sample_stats),
                "by_category": {
                    category: len(self.sample_manager.list_samples(category))
                    for category in self.sample_manager.categories.keys()
                },
            },
            "feedback": feedback_stats,
            "timestamp": datetime.now().isoformat(),
        }

        return learning_status

    def _analyze_with_claude(
        self, gdb_output: str, context: Dict[str, Any], client: Optional[Any] = None
    ) -> Dict[str, Any]:
        """
        使用Claude分析

        Args:
            gdb_output: GDB输出
            context: 上下文
            client: Claude客户端（可选）

        Returns:
            分析结果
        """
        # 如果没有提供客户端，需要自行创建
        if client is None:
            if not self.claude_api_key:
                return {"error": "未提供Claude API密钥", "success": False}

            try:
                # 动态导入Anthropic客户端
                try:
                    import anthropic
                except ImportError:
                    logger.error("未安装anthropic包，请使用 'pip install anthropic'")
                    return {"error": "未安装anthropic包", "success": False}

                # 创建客户端
                client = anthropic.Anthropic(api_key=self.claude_api_key)

            except Exception as e:
                logger.error(f"创建Claude客户端失败: {e}")
                return {"error": f"创建Claude客户端失败: {e!s}", "success": False}

        try:
            # 记录开始时间
            start_time = time.time()

            # 构建提示
            system_prompt = """你是一个专业的二进制程序分析专家，擅长分析GDB调试输出。
请识别并分析GDB输出中的漏洞和问题，提供详细的根本原因分析和修复建议。
输出应该采用JSON格式，包含以下字段：
- issue_type：问题类型（例如：buffer_overflow, null_pointer_dereference）
- severity：严重程度（low, medium, high, critical）
- description：问题详细描述
- root_cause：根本原因分析
- potential_impact：潜在影响（数组）
- remediation：修复建议（数组）
- code_snippet：可选，问题代码片段
"""

            # 添加上下文信息
            if context:
                context_string = "分析上下文信息：\n"
                for key, value in context.items():
                    if isinstance(value, dict):
                        context_string += f"- {key}:\n"
                        for sub_key, sub_value in value.items():
                            context_string += f"  - {sub_key}: {sub_value}\n"
                    else:
                        context_string += f"- {key}: {value}\n"

                system_prompt += "\n" + context_string

            # 发送请求
            response = client.messages.create(
                model="claude-3-opus-20240229",
                system=system_prompt,
                max_tokens=4000,
                messages=[
                    {
                        "role": "user",
                        "content": f"分析以下GDB调试输出并识别问题：\n\n```\n{gdb_output}\n```",
                    }
                ],
            )

            # 提取回答
            if response and response.content:
                content = response.content[0].text

                # 尝试提取JSON
                try:
                    # 查找JSON部分
                    import re

                    json_matches = re.findall(r"```json\n(.*?)\n```", content, re.DOTALL)

                    if json_matches:
                        # 使用第一个匹配
                        analysis_json = json.loads(json_matches[0])
                    else:
                        # 尝试直接解析整个回答
                        analysis_json = json.loads(content)

                    # 记录完成时间
                    analysis_time = time.time() - start_time

                    # 构建结果
                    return {
                        "result": analysis_json,
                        "model": "claude-3-opus-20240229",
                        "analysis_time_seconds": round(analysis_time, 2),
                        "success": True,
                    }

                except json.JSONDecodeError:
                    # 无法解析JSON，返回文本
                    logger.warning("Claude返回的不是有效JSON，尝试提取主要内容")

                    # 构建简单结构
                    analysis_result = {"description": content, "issue_type": "unknown"}

                    # 尝试提取问题类型
                    issue_types = [
                        "buffer_overflow",
                        "null_pointer",
                        "memory_leak",
                        "use_after_free",
                        "integer_overflow",
                        "race_condition",
                    ]

                    for issue in issue_types:
                        if issue in content.lower():
                            analysis_result["issue_type"] = issue
                            break

                    # 记录完成时间
                    analysis_time = time.time() - start_time

                    # 构建结果
                    return {
                        "result": analysis_result,
                        "model": "claude-3-opus-20240229",
                        "analysis_time_seconds": round(analysis_time, 2),
                        "success": True,
                        "format_warning": "Claude返回的不是有效JSON，已转换为简单结构",
                    }

            # 没有有效回答
            return {"error": "Claude未返回有效回答", "success": False}

        except Exception as e:
            logger.error(f"Claude分析失败: {e}")
            return {"error": f"Claude分析失败: {e!s}", "success": False}

    def _analyze_with_ollama(
        self, gdb_output: str, context: Dict[str, Any], client: Optional[Any] = None
    ) -> Dict[str, Any]:
        """
        使用Ollama分析

        Args:
            gdb_output: GDB输出
            context: 上下文
            client: Ollama客户端（可选）

        Returns:
            分析结果
        """
        # 如果没有提供客户端，使用HTTP请求
        if client is None:
            if not self.ollama_base_url:
                return {"error": "未提供Ollama基础URL", "success": False}

        try:
            # 记录开始时间
            start_time = time.time()

            # 构建提示
            system_prompt = """你是一个专业的二进制程序分析专家，擅长分析GDB调试输出。
请识别并分析GDB输出中的漏洞和问题，提供详细的根本原因分析和修复建议。
输出应该采用JSON格式，包含以下字段：
- issue_type：问题类型（例如：buffer_overflow, null_pointer_dereference）
- severity：严重程度（low, medium, high, critical）
- description：问题详细描述
- root_cause：根本原因分析
- potential_impact：潜在影响（数组）
- remediation：修复建议（数组）
- code_snippet：可选，问题代码片段
"""

            # 添加上下文信息
            if context:
                context_string = "分析上下文信息：\n"
                for key, value in context.items():
                    if isinstance(value, dict):
                        context_string += f"- {key}:\n"
                        for sub_key, sub_value in value.items():
                            context_string += f"  - {sub_key}: {sub_value}\n"
                    else:
                        context_string += f"- {key}: {value}\n"

                system_prompt += "\n" + context_string

            # 构建用户提示
            user_prompt = f"分析以下GDB调试输出并识别问题：\n\n```\n{gdb_output}\n```"

            # 如果有客户端，使用客户端
            if client:
                # 使用提供的客户端发送请求
                response = client.generate(
                    model=self.ollama_model, prompt=user_prompt, system=system_prompt, format="json"
                )

                # 提取结果
                if response and "response" in response:
                    content = response["response"]
                else:
                    return {"error": "Ollama未返回有效回答", "success": False}

            else:
                # 使用HTTP请求
                import requests

                # 构建请求
                request_data = {
                    "model": self.ollama_model,
                    "prompt": user_prompt,
                    "system": system_prompt,
                    "format": "json",
                    "options": {"temperature": 0.2, "top_p": 0.9},
                }

                # 发送请求
                response = requests.post(
                    f"{self.ollama_base_url}/api/generate", json=request_data, timeout=60
                )

                # 检查响应
                if response.status_code == 200:
                    result = response.json()
                    content = result.get("response", "")
                else:
                    return {"error": f"Ollama请求失败: {response.status_code}", "success": False}

            # 尝试解析JSON
            try:
                # 先尝试直接解析
                analysis_json = json.loads(content)

                # 记录完成时间
                analysis_time = time.time() - start_time

                # 构建结果
                return {
                    "result": analysis_json,
                    "model": self.ollama_model,
                    "analysis_time_seconds": round(analysis_time, 2),
                    "success": True,
                }

            except json.JSONDecodeError:
                # 尝试从文本中提取JSON
                import re

                json_matches = re.findall(r"```json\n(.*?)\n```", content, re.DOTALL)

                if not json_matches:
                    json_matches = re.findall(r"{.*}", content, re.DOTALL)

                if json_matches:
                    try:
                        # 使用第一个匹配
                        analysis_json = json.loads(json_matches[0])

                        # 记录完成时间
                        analysis_time = time.time() - start_time

                        # 构建结果
                        return {
                            "result": analysis_json,
                            "model": self.ollama_model,
                            "analysis_time_seconds": round(analysis_time, 2),
                            "success": True,
                        }
                    except json.JSONDecodeError:
                        pass

                # 构建简单结构
                logger.warning("Ollama返回的不是有效JSON，尝试提取主要内容")
                analysis_result = {"description": content, "issue_type": "unknown"}

                # 尝试提取问题类型
                issue_types = [
                    "buffer_overflow",
                    "null_pointer",
                    "memory_leak",
                    "use_after_free",
                    "integer_overflow",
                    "race_condition",
                ]

                for issue in issue_types:
                    if issue in content.lower():
                        analysis_result["issue_type"] = issue
                        break

                # 记录完成时间
                analysis_time = time.time() - start_time

                # 构建结果
                return {
                    "result": analysis_result,
                    "model": self.ollama_model,
                    "analysis_time_seconds": round(analysis_time, 2),
                    "success": True,
                    "format_warning": "Ollama返回的不是有效JSON，已转换为简单结构",
                }

        except Exception as e:
            logger.error(f"Ollama分析失败: {e}")
            return {"error": f"Ollama分析失败: {e!s}", "success": False}

    def _run_ollama_tuning(self, training_file: str) -> bool:
        """
        运行Ollama微调

        Args:
            training_file: 训练文件路径

        Returns:
            是否成功
        """
        # 检查训练文件是否存在
        if not os.path.exists(training_file):
            logger.error(f"训练文件不存在: {training_file}")
            return False

        try:
            # 临时微调模型目录
            tuned_model_path = os.path.join(self.model_base_dir, f"tuned_{int(time.time())}")

            # 读取训练样本
            with open(training_file, encoding="utf-8") as f:
                samples = json.load(f)

            # 创建Modelfile内容
            modelfile_content = [
                f"FROM {self.ollama_model}",
                "PARAMETER temperature 0.2",
                "PARAMETER top_p 0.9",
                'PARAMETER stop "\\n\\n"',
                'SYSTEM """你是一个专业的二进制程序分析专家，擅长分析GDB调试输出。\n请识别并分析GDB输出中的漏洞和问题，提供详细的根本原因分析和修复建议。\n输出应该采用JSON格式"""',
            ]

            # 添加训练样本
            for index, sample in enumerate(samples):
                gdb_output = sample.get("gdb_output", "")
                analysis = sample.get("analysis", {})

                # 跳过无效样本
                if not gdb_output or not analysis:
                    continue

                # 转换分析为JSON字符串
                analysis_json = json.dumps(analysis, ensure_ascii=False)

                # 转义引号
                escaped_gdb = gdb_output.replace('"', '\\"')
                escaped_json = analysis_json.replace('"', '\\"')

                # 添加到Modelfile
                modelfile_content.append(
                    f"""
# 样本 {index + 1}
TEMPLATE \"\"\"

<system>
You are a professional binary program analysis expert, skilled at analyzing GDB debugging output.
Please identify and analyze vulnerabilities and issues in GDB output, providing detailed root cause analysis and fix suggestions.
The output should be in JSON format
</system>

<user>
Analyze the following GDB debugging output and identify issues:

```
{{{{it.prompt}}}}
```
</user>

<assistant>
{{{{it.response}}}}
</assistant>
\"\"\"

<message prompt="{escaped_gdb}" response="{escaped_json}"/>
"""
                )

            # 创建Modelfile
            modelfile_path = os.path.join(tuned_model_path, "Modelfile")
            os.makedirs(os.path.dirname(modelfile_path), exist_ok=True)

            with open(modelfile_path, "w", encoding="utf-8") as f:
                f.write("\n".join(modelfile_content))

            # 创建微调模型名称
            tuned_model_name = f"sentinel-tuned-{int(time.time())}"

            # 运行Ollama命令
            logger.info(f"开始微调Ollama模型: {tuned_model_name}")
            create_cmd = ["ollama", "create", tuned_model_name, "-f", modelfile_path]

            # 执行命令
            result = subprocess.run(create_cmd, capture_output=True, text=True)

            # 检查命令是否成功
            if result.returncode != 0:
                logger.error(f"Ollama微调失败: {result.stderr}")
                return False

            # 更新当前模型名称
            self.ollama_model = tuned_model_name

            logger.info(f"Ollama微调成功: {tuned_model_name}")
            return True

        except Exception as e:
            logger.error(f"执行Ollama微调失败: {e}")
            return False

    def _check_model_tuning(self) -> None:
        """
        检查是否需要模型微调
        """
        # 检查是否启用模型微调
        if not self.enable_model_tuning:
            return

        # 检查是否已在进行微调
        if self.tuning_in_progress:
            return

        # 检查是否达到微调间隔
        time_since_last_tuning = time.time() - self.last_model_tuning_time
        if time_since_last_tuning >= self.tuning_interval_seconds:
            logger.info(
                f"达到微调间隔: {time_since_last_tuning / 3600:.2f}小时 >= {self.tuning_interval_seconds / 3600:.2f}小时"
            )

            # 触发反馈处理
            self.feedback_loop.process_feedback_batch()

            # 检查学习模式
            if self.learning_mode != LearningMode.PASSIVE:
                # 触发微调
                self.fine_tune_from_history()

    def _load_last_tuning_time(self) -> float:
        """
        加载上次微调时间

        Returns:
            上次微调时间戳
        """
        status_file = os.path.join(self.data_dir, "learning_status.json")

        if os.path.exists(status_file):
            try:
                with open(status_file, encoding="utf-8") as f:
                    status = json.load(f)

                return status.get("last_model_tuning_time", time.time())

            except Exception as e:
                logger.error(f"加载学习状态失败: {e}")

        return time.time()

    def _save_last_tuning_time(self) -> None:
        """
        保存上次微调时间
        """
        status_file = os.path.join(self.data_dir, "learning_status.json")

        try:
            # 读取现有状态（如果有）
            status = {}
            if os.path.exists(status_file):
                with open(status_file, encoding="utf-8") as f:
                    status = json.load(f)

            # 更新状态
            status["last_model_tuning_time"] = self.last_model_tuning_time
            status["learning_mode"] = self.learning_mode.value
            status["cumulative_learning_cycles"] = self.cumulative_learning_cycles
            status["last_updated"] = datetime.now().isoformat()

            # 保存状态
            with open(status_file, "w", encoding="utf-8") as f:
                json.dump(status, f, indent=2, ensure_ascii=False)

            logger.debug("学习状态已保存")

        except Exception as e:
            logger.error(f"保存学习状态失败: {e}")

    def _log_learning_event(self, event_data: Dict[str, Any]) -> None:
        """
        记录学习事件

        Args:
            event_data: 事件数据
        """
        try:
            # 确保事件数据有时间戳
            if "timestamp" not in event_data:
                event_data["timestamp"] = datetime.now().isoformat()

            # 写入历史文件
            with open(self.learning_history_file, "a", encoding="utf-8") as f:
                f.write(json.dumps(event_data) + "\n")

        except Exception as e:
            logger.error(f"记录学习事件失败: {e}")
