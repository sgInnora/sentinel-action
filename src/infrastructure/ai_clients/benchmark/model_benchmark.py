"""
AI模型性能基准测试
-------------

测试不同AI模型的性能和可靠性。
"""

import argparse
import json
import logging
import os
import time
from datetime import datetime
from typing import Any, Dict, List, Optional

import matplotlib.pyplot as plt
import numpy as np

from ..providers import get_provider, list_providers
from ..providers.base_provider import AIRequestConfig


# 配置日志
logging.basicConfig(
    level=logging.INFO, format="%(asctime)s - %(name)s - %(levelname)s - %(message)s"
)
logger = logging.getLogger(__name__)


class ModelBenchmark:
    """AI模型性能基准测试"""

    def __init__(self, results_dir: str = "benchmark_results") -> None:
        """
        初始化基准测试

        Args:
            results_dir: 结果保存目录
        """
        self.results_dir = results_dir

        if not os.path.exists(results_dir):
            os.makedirs(results_dir, exist_ok=True)

    def run_benchmark(
        self,
        provider_types: List[str] = None,
        models: Dict[str, List[str]] = None,
        iterations: int = 5,
        prompts: Optional[List[str]] = None,
        save_results: bool = True,
        plot_results: bool = True,
    ) -> Dict[str, Any]:
        """
        运行基准测试

        Args:
            provider_types: 提供商类型列表
            models: 每个提供商的模型列表
            iterations: 每个模型的测试次数
            prompts: 测试提示词列表
            save_results: 是否保存结果
            plot_results: 是否绘制图表

        Returns:
            测试结果
        """
        # 使用默认提供商和模型（如果未指定）
        if provider_types is None:
            available_providers = list_providers()
            provider_types = [p for p in available_providers if p != "base"]

        if models is None:
            models = {
                "openai": ["gpt-3.5-turbo", "gpt-4-turbo"],
                "anthropic": ["claude-3-haiku-20240307", "claude-3-sonnet-20240229"],
                "ollama": ["llama3", "gemma"],
            }

        # 默认测试提示词
        if prompts is None:
            prompts = [
                "分析一个简单的C程序中的缓冲区溢出漏洞",
                "识别二进制文件中的加密算法",
                "解释如何使用静态分析工具检测内存泄漏",
                "描述函数调用约定在不同架构中的区别",
                "分析一个PE文件的导入表并识别潜在的恶意行为",
            ]

        results = {
            "timestamp": datetime.now().isoformat(),
            "configuration": {
                "provider_types": provider_types,
                "models": models,
                "iterations": iterations,
                "prompt_count": len(prompts),
            },
            "results": {},
        }

        # 运行测试
        for provider_type in provider_types:
            provider_results = {}

            try:
                provider = get_provider(provider_type)
                logger.info(f"初始化提供商: {provider_type}")

                if provider is None:
                    logger.error(f"提供商初始化失败: {provider_type}")
                    continue

                # 获取该提供商支持的模型
                provider_model_list = models.get(provider_type, [])

                # 确保至少有一个模型
                if not provider_model_list:
                    logger.warning(f"未为提供商 {provider_type} 指定模型，跳过")
                    continue

                for model in provider_model_list:
                    logger.info(f"测试模型: {provider_type}/{model}")

                    model_results = {
                        "latencies": [],
                        "input_tokens": [],
                        "output_tokens": [],
                        "success_count": 0,
                        "error_count": 0,
                        "responses": [],
                        "prompt_results": {},
                    }

                    # 测试每个提示词
                    for i, prompt in enumerate(prompts):
                        prompt_id = f"prompt_{i}"
                        prompt_result = self._test_prompt(provider, model, prompt, iterations)
                        model_results["prompt_results"][prompt_id] = prompt_result

                        # 更新聚合结果
                        model_results["latencies"].extend(prompt_result.get("latencies", []))
                        model_results["input_tokens"].extend(prompt_result.get("input_tokens", []))
                        model_results["output_tokens"].extend(
                            prompt_result.get("output_tokens", [])
                        )
                        model_results["success_count"] += prompt_result.get("success_count", 0)
                        model_results["error_count"] += prompt_result.get("error_count", 0)

                    # 计算聚合统计
                    if model_results["latencies"]:
                        model_results["min_latency"] = min(model_results["latencies"])
                        model_results["max_latency"] = max(model_results["latencies"])
                        model_results["avg_latency"] = sum(model_results["latencies"]) / len(
                            model_results["latencies"]
                        )
                        model_results["median_latency"] = sorted(model_results["latencies"])[
                            len(model_results["latencies"]) // 2
                        ]

                        # 计算p95和p99延迟
                        sorted_latencies = sorted(model_results["latencies"])
                        p95_index = int(len(sorted_latencies) * 0.95)
                        p99_index = int(len(sorted_latencies) * 0.99)

                        model_results["p95_latency"] = sorted_latencies[
                            min(p95_index, len(sorted_latencies) - 1)
                        ]
                        model_results["p99_latency"] = sorted_latencies[
                            min(p99_index, len(sorted_latencies) - 1)
                        ]

                    if model_results["input_tokens"]:
                        model_results["avg_input_tokens"] = sum(
                            model_results["input_tokens"]
                        ) / len(model_results["input_tokens"])

                    if model_results["output_tokens"]:
                        model_results["avg_output_tokens"] = sum(
                            model_results["output_tokens"]
                        ) / len(model_results["output_tokens"])

                    # 计算成功率
                    total_iterations = model_results["success_count"] + model_results["error_count"]
                    model_results["success_rate"] = (
                        model_results["success_count"] / total_iterations
                        if total_iterations > 0
                        else 0.0
                    )

                    provider_results[model] = model_results

                    logger.info(
                        f"模型 {model} 测试完成，成功率: {model_results['success_rate']:.2f}, "
                        f"平均延迟: {model_results.get('avg_latency', 0):.2f}秒"
                    )

                results["results"][provider_type] = provider_results

            except Exception as e:
                logger.error(f"测试提供商 {provider_type} 时出错: {e}")
                results["results"][provider_type] = {"error": str(e)}

        # 保存结果
        if save_results:
            self._save_results(results)

        # 绘制图表
        if plot_results:
            self._plot_results(results)

        return results

    def _test_prompt(
        self, provider: Any, model: str, prompt: str, iterations: int
    ) -> Dict[str, Any]:
        """
        测试单个提示词

        Args:
            provider: AI提供商实例
            model: 模型名称
            prompt: 测试提示词
            iterations: 测试次数

        Returns:
            测试结果
        """
        results = {
            "prompt": prompt,
            "model": model,
            "iterations": iterations,
            "latencies": [],
            "input_tokens": [],
            "output_tokens": [],
            "success_count": 0,
            "error_count": 0,
            "responses": [],
        }

        total_start = time.time()

        for i in range(iterations):
            logger.debug(f"测试 {model} 迭代 {i + 1}/{iterations}")

            try:
                # 使用较严格的超时设置
                config = AIRequestConfig(
                    temperature=0.0,  # 使用确定性输出
                    max_tokens=200,  # 限制输出长度
                    timeout=60.0,  # 1分钟超时
                    retry_count=2,  # 最多重试2次
                )

                start_time = time.time()

                # 如果提供商支持，使用内部基准测试
                if hasattr(provider, "run_performance_test") and i == 0:
                    # 仅运行一次内部测试
                    internal_results = provider.run_performance_test(prompt, model, 1)
                    logger.info(f"使用内部性能测试: {model}")

                    # 合并结果
                    results["latencies"].extend(internal_results.get("latencies", []))
                    results["input_tokens"].extend(internal_results.get("input_tokens", []))
                    results["output_tokens"].extend(internal_results.get("output_tokens", []))
                    results["success_count"] += internal_results.get("success_count", 0)
                    results["error_count"] += internal_results.get("error_count", 0)

                    # 跳过外部测试
                    continue

                # 使用普通的聊天API
                messages = provider.format_prompt("你是一个二进制安全分析专家", prompt)
                response = provider.chat(messages, model, config)

                latency = time.time() - start_time

                # 收集结果
                results["latencies"].append(latency)

                # 记录token使用情况
                input_tokens = response.usage.get("input_tokens", 0)
                output_tokens = response.usage.get("output_tokens", 0)

                results["input_tokens"].append(input_tokens)
                results["output_tokens"].append(output_tokens)

                # 记录响应
                response_data = {
                    "content": (
                        response.content[:500] + "..."
                        if len(response.content) > 500
                        else response.content
                    ),
                    "finish_reason": response.finish_reason,
                    "latency": latency,
                    "tokens": response.usage,
                }

                results["responses"].append(response_data)

                if response.finish_reason != "error":
                    results["success_count"] += 1
                else:
                    results["error_count"] += 1
                    logger.warning(
                        f"模型 {model} 响应错误: {response.metadata.get('error', '未知错误')}"
                    )

                # 添加短暂延迟避免速率限制
                time.sleep(1.0)

            except Exception as e:
                logger.error(f"测试模型 {model} 迭代 {i + 1} 失败: {e}")
                results["error_count"] += 1

                # 记录错误
                results["responses"].append({"error": str(e), "error_type": type(e).__name__})

                # 更长的延迟以防速率限制
                time.sleep(2.0)

        results["total_time"] = time.time() - total_start

        # 计算统计数据
        if results["latencies"]:
            results["min_latency"] = min(results["latencies"])
            results["max_latency"] = max(results["latencies"])
            results["avg_latency"] = sum(results["latencies"]) / len(results["latencies"])
            results["median_latency"] = sorted(results["latencies"])[len(results["latencies"]) // 2]

        if results["input_tokens"]:
            results["avg_input_tokens"] = sum(results["input_tokens"]) / len(
                results["input_tokens"]
            )

        if results["output_tokens"]:
            results["avg_output_tokens"] = sum(results["output_tokens"]) / len(
                results["output_tokens"]
            )

        # 计算成功率
        total_iterations = results["success_count"] + results["error_count"]
        results["success_rate"] = (
            results["success_count"] / total_iterations if total_iterations > 0 else 0.0
        )

        return results

    def _save_results(self, results: Dict[str, Any]) -> None:
        """
        保存测试结果

        Args:
            results: 测试结果
        """
        timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
        filename = os.path.join(self.results_dir, f"benchmark_{timestamp}.json")

        with open(filename, "w", encoding="utf-8") as f:
            json.dump(results, f, ensure_ascii=False, indent=2)

        logger.info(f"已保存结果到 {filename}")

        # 保存摘要
        summary = self._generate_summary(results)
        summary_filename = os.path.join(self.results_dir, f"summary_{timestamp}.txt")

        with open(summary_filename, "w", encoding="utf-8") as f:
            f.write(summary)

        logger.info(f"已保存摘要到 {summary_filename}")

    def _generate_summary(self, results: Dict[str, Any]) -> str:
        """
        生成测试结果摘要

        Args:
            results: 测试结果

        Returns:
            摘要文本
        """
        summary = [
            "模型性能基准测试摘要",
            "===============================",
            f"测试时间: {results['timestamp']}",
            f"提供商: {', '.join(results['configuration']['provider_types'])}",
            f"总提示词数: {results['configuration']['prompt_count']}",
            f"每个提示词迭代次数: {results['configuration']['iterations']}",
            "\n模型性能比较:",
            "-------------------------------",
        ]

        model_metrics = []

        # 收集模型指标
        for provider_type, provider_results in results["results"].items():
            if isinstance(provider_results, dict) and "error" not in provider_results:
                for model, model_results in provider_results.items():
                    if "avg_latency" in model_results:
                        model_metrics.append(
                            {
                                "provider": provider_type,
                                "model": model,
                                "success_rate": model_results.get("success_rate", 0.0),
                                "avg_latency": model_results.get("avg_latency", 0.0),
                                "median_latency": model_results.get("median_latency", 0.0),
                                "p95_latency": model_results.get("p95_latency", 0.0),
                                "avg_input_tokens": model_results.get("avg_input_tokens", 0),
                                "avg_output_tokens": model_results.get("avg_output_tokens", 0),
                            }
                        )

        # 按平均延迟排序
        model_metrics.sort(key=lambda x: x["avg_latency"])

        # 添加到摘要
        for metric in model_metrics:
            summary.append(f"\n{metric['provider']}/{metric['model']}:")
            summary.append(f"  成功率: {metric['success_rate']:.2%}")
            summary.append(f"  平均延迟: {metric['avg_latency']:.2f}秒")
            summary.append(f"  中位延迟: {metric['median_latency']:.2f}秒")
            summary.append(f"  P95延迟: {metric['p95_latency']:.2f}秒")
            summary.append(f"  平均输入Token: {metric['avg_input_tokens']:.1f}")
            summary.append(f"  平均输出Token: {metric['avg_output_tokens']:.1f}")

        summary.append("\n\n错误报告:")
        summary.append("-------------------------------")

        # 添加错误信息
        has_errors = False
        for provider_type, provider_results in results["results"].items():
            if isinstance(provider_results, dict):
                if "error" in provider_results:
                    summary.append(f"\n{provider_type}: {provider_results['error']}")
                    has_errors = True
                else:
                    for model, model_results in provider_results.items():
                        if model_results.get("error_count", 0) > 0:
                            summary.append(
                                f"\n{provider_type}/{model}: {model_results['error_count']} 错误"
                            )
                            has_errors = True

        if not has_errors:
            summary.append("\n未发现错误")

        return "\n".join(summary)

    def _plot_results(self, results: Dict[str, Any]) -> None:
        """
        绘制结果图表

        Args:
            results: 测试结果
        """
        timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")

        try:
            # 提取绘图数据
            models = []
            avg_latencies = []
            success_rates = []
            providers = []

            for provider_type, provider_results in results["results"].items():
                if isinstance(provider_results, dict) and "error" not in provider_results:
                    for model, model_results in provider_results.items():
                        if "avg_latency" in model_results:
                            models.append(f"{model}")
                            avg_latencies.append(model_results.get("avg_latency", 0.0))
                            success_rates.append(
                                model_results.get("success_rate", 0.0) * 100
                            )  # 转为百分比
                            providers.append(provider_type)

            if not models:
                logger.warning("没有足够的数据用于绘图")
                return

            # 设置图表样式
            plt.style.use("ggplot")

            # 创建图表
            fig, (ax1, ax2) = plt.subplots(2, 1, figsize=(12, 10))

            # 设置颜色映射
            provider_colors = {
                "openai": "green",
                "anthropic": "blue",
                "ollama": "orange",
                "other": "gray",
            }

            # 绘制延迟图表
            bar_positions = np.arange(len(models))
            bar_colors = [provider_colors.get(p, "gray") for p in providers]

            bars = ax1.bar(bar_positions, avg_latencies, color=bar_colors, alpha=0.7)

            # 添加数值标签
            for bar, latency in zip(bars, avg_latencies):
                height = bar.get_height()
                ax1.text(
                    bar.get_x() + bar.get_width() / 2.0,
                    height + 0.1,
                    f"{latency:.2f}s",
                    ha="center",
                    va="bottom",
                    fontsize=8,
                )

            # 设置标题和标签
            ax1.set_title("模型平均延迟比较", fontsize=14)
            ax1.set_ylabel("平均延迟 (秒)", fontsize=12)
            ax1.set_xticks(bar_positions)
            ax1.set_xticklabels(models, rotation=45, ha="right", fontsize=10)

            # 绘制成功率图表
            bars = ax2.bar(bar_positions, success_rates, color=bar_colors, alpha=0.7)

            # 添加数值标签
            for bar, rate in zip(bars, success_rates):
                height = bar.get_height()
                ax2.text(
                    bar.get_x() + bar.get_width() / 2.0,
                    height + 1,
                    f"{rate:.1f}%",
                    ha="center",
                    va="bottom",
                    fontsize=8,
                )

            # 设置标题和标签
            ax2.set_title("模型成功率比较", fontsize=14)
            ax2.set_ylabel("成功率 (%)", fontsize=12)
            ax2.set_xticks(bar_positions)
            ax2.set_xticklabels(models, rotation=45, ha="right", fontsize=10)
            ax2.set_ylim(0, 105)  # 限制y轴范围

            # 添加图例
            legend_handles = [plt.Rectangle((0, 0), 1, 1, color=color) for color in set(bar_colors)]
            legend_labels = list(set(providers))
            ax1.legend(legend_handles, legend_labels, loc="upper right")

            # 调整布局
            plt.tight_layout()

            # 保存图表
            plot_filename = os.path.join(self.results_dir, f"benchmark_plot_{timestamp}.png")
            plt.savefig(plot_filename, dpi=300)
            plt.close()

            logger.info(f"已保存图表到 {plot_filename}")

        except Exception as e:
            logger.error(f"绘制图表时出错: {e}")

    def compare_models(self, benchmark_file: str = None) -> None:
        """
        比较模型性能

        Args:
            benchmark_file: 基准测试结果文件
        """
        # 如果未指定文件，使用最新的结果
        if benchmark_file is None:
            files = [
                f
                for f in os.listdir(self.results_dir)
                if f.startswith("benchmark_") and f.endswith(".json")
            ]
            if not files:
                logger.error("未找到基准测试结果文件")
                return

            files.sort(reverse=True)  # 最新的文件在前
            benchmark_file = os.path.join(self.results_dir, files[0])

        # 加载结果
        with open(benchmark_file, encoding="utf-8") as f:
            results = json.load(f)

        # 打印比较报告
        summary = self._generate_summary(results)
        print(summary)

        # 再次绘制图表
        self._plot_results(results)


def main() -> None:
    """命令行入口点"""
    parser = argparse.ArgumentParser(description="AI模型性能基准测试")
    parser.add_argument("--providers", nargs="+", help="要测试的提供商类型")
    parser.add_argument("--iterations", type=int, default=5, help="每个提示词的测试次数")
    parser.add_argument("--results-dir", default="benchmark_results", help="结果保存目录")
    parser.add_argument("--compare", action="store_true", help="比较已有的基准测试结果")
    parser.add_argument("--file", help="基准测试结果文件（用于比较）")

    args = parser.parse_args()

    benchmark = ModelBenchmark(results_dir=args.results_dir)

    if args.compare:
        benchmark.compare_models(args.file)
    else:
        providers = args.providers.split(",") if args.providers else None
        benchmark.run_benchmark(provider_types=providers, iterations=args.iterations)


if __name__ == "__main__":
    main()
