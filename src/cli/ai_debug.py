"""
AI调试工具CLI
------------

提供交互式命令行界面用于AI辅助调试和自学习功能。
"""

import argparse
import json
import logging
import os
import sys
import time
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

from ..ai.learning.gdb_analyzer import GdbAnalyzer
from ..tools.autogdb.ai_integration import AutoGdbAIIntegration
from .interactive_shell import InteractiveShell, ProgressSpinner


# 配置日志
logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s - %(name)s - %(levelname)s - %(message)s",
    handlers=[
        logging.StreamHandler(),
        logging.FileHandler(os.path.join("logs", "ai_debug.log"), "a"),
    ],
)

logger = logging.getLogger("ai-debug-cli")


class AIDebugCLI(InteractiveShell):
    """AI调试命令行工具"""

    PROMPT = "ai-debug> "
    INTRO = """
=== Innora Sentinel AI调试工具 ===
使用AI分析调试输出和自动学习改进。
输入'help'查看可用命令，'exit'退出。
    """

    def __init__(
        self,
        claude_api_key: Optional[str] = None,
        claude_model: str = "claude-3.5-sonnet-20240620",
        ollama_base_url: str = "http://localhost:11434",
        ollama_model: str = "qwen2.5-coder",
        enable_auto_learning: bool = True,
    ):
        """
        初始化AI调试CLI

        Args:
            claude_api_key: Claude API密钥
            claude_model: Claude模型名称
            ollama_base_url: Ollama API基础URL
            ollama_model: Ollama模型名称
            enable_auto_learning: 是否启用自动学习
        """
        super().__init__()

        # 初始化AI集成
        self.ai_integration = AutoGdbAIIntegration(
            claude_api_key=claude_api_key,
            claude_model=claude_model,
            ollama_base_url=ollama_base_url,
            ollama_model=ollama_model,
            enable_auto_learning=enable_auto_learning,
        )

        # 状态和设置
        self.settings = {
            "output_dir": os.path.join("results", "ai_debug"),
            "auto_save": True,
            "verbose": False,
            "analysis_format": "json",
        }

        # 创建输出目录
        os.makedirs(self.settings["output_dir"], exist_ok=True)

        # 注册命令
        self._register_commands()

    def _register_commands(self) -> None:
        """注册所有命令"""
        self.register_command(
            "analyze", self.do_analyze, "分析调试输出文件", "<文件路径> [上下文文件路径]"
        )
        self.register_command(
            "analyze_text", self.do_analyze_text, "分析调试文本", "--开始交互式文本输入模式--"
        )
        self.register_command("tune", self.do_tune, "微调Ollama模型", "[样本数量=20]")
        self.register_command(
            "compare", self.do_compare, "比较Claude和Ollama分析结果", "<文件路径> [上下文文件路径]"
        )
        self.register_command(
            "learning_cycle",
            self.do_learning_cycle,
            "运行完整学习周期",
            "[迭代次数=3] [每次样本数=5]",
        )
        self.register_command("settings", self.do_settings, "查看或更改设置", "[设置名称] [新值]")
        self.register_command(
            "models", self.do_models, "查看可用的AI模型", "[provider: claude|ollama]"
        )

    def do_analyze(self, args: Any) -> None:
        """分析调试输出文件"""
        args_list = args.split(maxsplit=1)
        if not args_list:
            print("错误: 必须提供文件路径")
            return

        file_path = args_list[0]
        context_path = args_list[1] if len(args_list) > 1 else None

        # 检查文件是否存在
        if not os.path.exists(file_path):
            print(f"错误: 文件不存在: {file_path}")
            return

        if context_path and not os.path.exists(context_path):
            print(f"警告: 上下文文件不存在: {context_path}")
            context_path = None

        try:
            # 读取文件
            with open(file_path, encoding="utf-8") as f:
                debug_output = f.read()

            # 读取上下文文件（如果存在）
            context = None
            if context_path:
                with open(context_path, encoding="utf-8") as f:
                    context = json.load(f)

            # 分析
            spinner = ProgressSpinner("分析中...")
            spinner.start()

            result = self.ai_integration.analyze_output(debug_output, context)

            spinner.stop()

            # 显示结果
            self._display_result(result)

            # 保存结果
            if self.settings["auto_save"]:
                self._save_result(result, "analysis")

        except Exception as e:
            print(f"分析失败: {e}")
            logger.exception("分析文件失败")

    def do_analyze_text(self, args: Any) -> None:
        """交互式分析调试文本"""
        # 读取多行文本
        print("请输入调试输出文本（输入'---END---'结束）:")
        lines = []

        while True:
            line = input()
            if line.strip() == "---END---":
                break
            lines.append(line)

        debug_output = "\n".join(lines)

        if not debug_output.strip():
            print("错误: 没有提供文本")
            return

        # 询问是否提供上下文
        use_context = input("是否提供上下文信息？(y/n): ").lower() == "y"
        context = None

        if use_context:
            print("请输入JSON格式的上下文信息（输入'---END---'结束）:")
            context_lines = []

            while True:
                line = input()
                if line.strip() == "---END---":
                    break
                context_lines.append(line)

            context_text = "\n".join(context_lines)

            if context_text.strip():
                try:
                    context = json.loads(context_text)
                except json.JSONDecodeError:
                    print("警告: 上下文不是有效的JSON，将被忽略")

        try:
            # 分析
            spinner = ProgressSpinner("分析中...")
            spinner.start()

            result = self.ai_integration.analyze_output(debug_output, context)

            spinner.stop()

            # 显示结果
            self._display_result(result)

            # 保存结果
            if self.settings["auto_save"]:
                self._save_result(result, "text_analysis")

        except Exception as e:
            print(f"分析失败: {e}")
            logger.exception("分析文本失败")

    def do_tune(self, args: Any) -> None:
        """微调Ollama模型"""
        try:
            # 解析参数
            sample_count = 20
            if args.strip():
                try:
                    sample_count = int(args)
                    if sample_count <= 0:
                        print("错误: 样本数量必须大于0")
                        return
                except ValueError:
                    print("错误: 样本数量必须是整数")
                    return

            # 开始微调
            print(f"开始微调Ollama模型，使用 {sample_count} 个样本...")
            spinner = ProgressSpinner("微调中...")
            spinner.start()

            success = self.ai_integration.fine_tune_model(sample_count)

            spinner.stop()

            if success:
                print("微调成功！新模型已经可用。")
                print(
                    f"当前使用的模型: {self.ai_integration.analyzer.learning_manager.ollama_model}"
                )
            else:
                print("微调失败，请查看日志了解详情。")

        except Exception as e:
            print(f"微调失败: {e}")
            logger.exception("微调模型失败")

    def do_compare(self, args: Any) -> None:
        """比较Claude和Ollama分析结果"""
        args_list = args.split(maxsplit=1)
        if not args_list:
            print("错误: 必须提供文件路径")
            return

        file_path = args_list[0]
        context_path = args_list[1] if len(args_list) > 1 else None

        # 检查文件是否存在
        if not os.path.exists(file_path):
            print(f"错误: 文件不存在: {file_path}")
            return

        if context_path and not os.path.exists(context_path):
            print(f"警告: 上下文文件不存在: {context_path}")
            context_path = None

        try:
            # 读取文件
            with open(file_path, encoding="utf-8") as f:
                debug_output = f.read()

            # 读取上下文文件（如果存在）
            context = None
            if context_path:
                with open(context_path, encoding="utf-8") as f:
                    context = json.load(f)

            # 比较分析
            print("开始比较Claude和Ollama的分析结果...")
            spinner = ProgressSpinner("比较中...")
            spinner.start()

            comparison = self.ai_integration.analyzer.learning_manager.compare_analyses(
                debug_output, context
            )

            spinner.stop()

            # 显示分数
            claude_score = comparison.get("scores", {}).get("claude", 0)
            ollama_score = comparison.get("scores", {}).get("ollama", 0)
            time_ratio = comparison.get("scores", {}).get("time_ratio", 0)

            print("\n===== 比较结果 =====")
            print(f"Claude 分数: {claude_score:.2f}")
            print(f"Ollama 分数: {ollama_score:.2f}")
            print(f"时间比率: {time_ratio:.2f}")

            # 如果设置为详细模式，显示更多信息
            if self.settings["verbose"]:
                print("\nClaude 分析结果:")
                self._display_result(comparison.get("claude", {}))

                print("\nOllama 分析结果:")
                self._display_result(comparison.get("ollama", {}))

            # 保存结果
            if self.settings["auto_save"]:
                self._save_result(comparison, "comparison")

        except Exception as e:
            print(f"比较失败: {e}")
            logger.exception("比较分析失败")

    def do_learning_cycle(self, args: Any) -> None:
        """运行完整学习周期"""
        try:
            # 解析参数
            args_list = args.split()
            iterations = 3
            samples_per_iteration = 5

            if len(args_list) >= 1:
                try:
                    iterations = int(args_list[0])
                    if iterations <= 0:
                        print("错误: 迭代次数必须大于0")
                        return
                except ValueError:
                    print("错误: 迭代次数必须是整数")
                    return

            if len(args_list) >= 2:
                try:
                    samples_per_iteration = int(args_list[1])
                    if samples_per_iteration <= 0:
                        print("错误: 每次样本数必须大于0")
                        return
                except ValueError:
                    print("错误: 每次样本数必须是整数")
                    return

            # 开始学习周期
            print(f"开始学习周期，迭代次数: {iterations}，每次样本数: {samples_per_iteration}")
            spinner = ProgressSpinner("学习中...")
            spinner.start()

            result = self.ai_integration.run_improvement_cycle(iterations, samples_per_iteration)

            spinner.stop()

            # 显示结果
            if result.get("success", False):
                print("学习周期完成！")

                if result.get("iterations"):
                    print("\n迭代结果:")
                    for i, iter_result in enumerate(result["iterations"], 1):
                        status = "成功" if iter_result.get("success", False) else "失败"
                        model = iter_result.get("model", "未知")
                        print(f"  迭代 {i}: {status} - 模型: {model}")
            else:
                print(f"学习周期失败: {result.get('error', '未知错误')}")

            # 保存结果
            if self.settings["auto_save"]:
                self._save_result(result, "learning_cycle")

        except Exception as e:
            print(f"学习周期失败: {e}")
            logger.exception("学习周期失败")

    def do_settings(self, args: Any) -> None:
        """查看或更改设置"""
        args_list = args.split(maxsplit=1)

        # 无参数，显示所有设置
        if not args_list:
            print("\n当前设置:")
            for key, value in self.settings.items():
                print(f"  {key} = {value}")
            return

        setting_name = args_list[0]

        # 检查设置是否存在
        if setting_name not in self.settings:
            print(f"错误: 未知设置: {setting_name}")
            print("可用设置: " + ", ".join(self.settings.keys()))
            return

        # 如果没有提供新值，显示当前值
        if len(args_list) == 1:
            print(f"{setting_name} = {self.settings[setting_name]}")
            return

        # 更新设置
        new_value = args_list[1]

        # 根据设置类型处理值
        if setting_name in ["auto_save", "verbose"]:
            self.settings[setting_name] = new_value.lower() in ["true", "yes", "1", "y"]
        elif setting_name == "output_dir":
            path = os.path.abspath(new_value)
            os.makedirs(path, exist_ok=True)
            self.settings[setting_name] = path
        elif setting_name == "analysis_format":
            if new_value not in ["json", "text"]:
                print("错误: 无效的格式，必须是 'json' 或 'text'")
                return
            self.settings[setting_name] = new_value
        else:
            self.settings[setting_name] = new_value

        print(f"设置已更新: {setting_name} = {self.settings[setting_name]}")

    def do_models(self, args: Any) -> None:
        """查看可用的AI模型"""
        provider = args.strip().lower() if args.strip() else None

        # Claude模型
        if provider is None or provider == "claude":
            print("\nClaude模型:")
            print(f"  当前使用: {self.ai_integration.analyzer.learning_manager.claude_model}")
            print("  可用模型:")
            print("    - claude-3.5-sonnet-20240620")
            print("    - claude-3-opus-20240229")
            print("    - claude-3.5-sonnet")

        # Ollama模型
        if provider is None or provider == "ollama":
            print("\nOllama模型:")
            current_model = self.ai_integration.analyzer.learning_manager.ollama_model
            print(f"  当前使用: {current_model}")

            try:
                # 尝试列出已安装的Ollama模型
                if self.ai_integration.analyzer.learning_manager.ollama_provider:
                    models = (
                        self.ai_integration.analyzer.learning_manager.ollama_provider.list_models()
                    )

                    if models:
                        print("  已安装模型:")
                        for model in models:
                            if model == current_model:
                                print(f"    - {model} (当前)")
                            else:
                                print(f"    - {model}")
                    else:
                        print("  未找到已安装的模型")
                else:
                    print("  无法连接到Ollama服务")
            except Exception as e:
                print(f"  获取Ollama模型列表失败: {e}")

    def _display_result(self, result: Dict[str, Any]) -> None:
        """
        显示分析结果

        Args:
            result: 分析结果
        """
        if not result:
            print("无结果")
            return

        if "error" in result:
            print(f"错误: {result['error']}")
            return

        # 显示基本信息
        if "model" in result:
            print(f"模型: {result['model']}")

        if "processing_time" in result:
            print(f"处理时间: {result['processing_time']:.2f}秒")

        # 获取结果内容
        if "result" not in result:
            print(json.dumps(result, indent=2, ensure_ascii=False))
            return

        content = result["result"]

        # 根据格式选择显示方式
        if self.settings["analysis_format"] == "json":
            # JSON格式
            if isinstance(content, dict):
                print(json.dumps(content, indent=2, ensure_ascii=False))
            elif isinstance(content, str):
                # 尝试解析为JSON
                try:
                    json_content = json.loads(content)
                    print(json.dumps(json_content, indent=2, ensure_ascii=False))
                except json.JSONDecodeError:
                    print(content)
            else:
                print(content)
        else:
            # 文本格式
            if isinstance(content, dict):
                # 显示摘要
                if "summary" in content:
                    print("\n摘要:")
                    print(content["summary"])

                # 显示问题
                if "issues" in content and isinstance(content["issues"], list):
                    print(f"\n发现问题: {len(content['issues'])}")
                    for i, issue in enumerate(content["issues"], 1):
                        severity = issue.get("severity", "info").upper()
                        print(f"{i}. [{severity}] {issue.get('description', '')}")
                        if "evidence" in issue and self.settings["verbose"]:
                            print(f"   证据: {issue['evidence']}")

                # 显示漏洞
                if "vulnerabilities" in content and isinstance(content["vulnerabilities"], list):
                    print(f"\n发现漏洞: {len(content['vulnerabilities'])}")
                    for i, vuln in enumerate(content["vulnerabilities"], 1):
                        severity = vuln.get("severity", "info").upper()
                        vuln_type = vuln.get("type", "未知")
                        print(f"{i}. [{severity}] {vuln_type}: {vuln.get('description', '')}")
                        if "evidence" in vuln and self.settings["verbose"]:
                            print(f"   证据: {vuln['evidence']}")

                # 显示下一步
                if "next_steps" in content and isinstance(content["next_steps"], list):
                    print("\n建议的后续步骤:")
                    for i, step in enumerate(content["next_steps"], 1):
                        print(f"{i}. {step}")
            else:
                # 直接显示内容
                print(content)

    def _save_result(self, result: Dict[str, Any], prefix: str) -> None:
        """
        保存分析结果

        Args:
            result: 分析结果
            prefix: 文件名前缀
        """
        timestamp = time.strftime("%Y%m%d_%H%M%S")
        file_path = os.path.join(self.settings["output_dir"], f"{prefix}_{timestamp}.json")

        with open(file_path, "w", encoding="utf-8") as f:
            json.dump(result, f, indent=2, ensure_ascii=False)

        print(f"结果已保存到: {file_path}")


def parse_args() -> Any:
    """解析命令行参数"""
    parser = argparse.ArgumentParser(description="AI调试工具CLI")

    parser.add_argument("-a", "--analyze", type=str, help="分析调试输出文件")
    parser.add_argument("-c", "--context", type=str, help="上下文文件路径")
    parser.add_argument("-t", "--tune", action="store_true", help="微调Ollama模型")
    parser.add_argument("-s", "--samples", type=int, default=20, help="微调使用的样本数量")
    parser.add_argument("-m", "--model", type=str, help="使用的Ollama模型")
    parser.add_argument(
        "--claude-model", type=str, default="claude-3.5-sonnet-20240620", help="使用的Claude模型"
    )
    parser.add_argument("--no-learning", action="store_true", help="禁用自动学习")
    parser.add_argument(
        "--ollama-url", type=str, default="http://localhost:11434", help="Ollama API URL"
    )
    parser.add_argument("--verbose", action="store_true", help="显示详细信息")
    parser.add_argument("--output-dir", type=str, help="输出目录")

    return parser.parse_args()


def main() -> int:
    """主函数"""
    # 解析命令行参数
    args = parse_args()

    # 获取 Claude API 密钥
    claude_api_key = os.environ.get("ANTHROPIC_API_KEY")

    if not claude_api_key:
        print("警告: 未设置ANTHROPIC_API_KEY环境变量，Claude功能将不可用")

    # 创建CLI
    cli = AIDebugCLI(
        claude_api_key=claude_api_key,
        claude_model=args.claude_model,
        ollama_base_url=args.ollama_url,
        ollama_model=args.model or "qwen2.5-coder",
        enable_auto_learning=not args.no_learning,
    )

    # 设置选项
    if args.verbose:
        cli.settings["verbose"] = True

    if args.output_dir:
        output_dir = os.path.abspath(args.output_dir)
        os.makedirs(output_dir, exist_ok=True)
        cli.settings["output_dir"] = output_dir

    # 处理命令行操作
    if args.analyze:
        # 分析文件
        cli.do_analyze(f"{args.analyze} {args.context or ''}")
        return 0

    if args.tune:
        # 微调模型
        cli.do_tune(str(args.samples))
        return 0

    # 如果没有特定操作，启动交互式shell
    cli.cmdloop()
    return 0


if __name__ == "__main__":
    sys.exit(main())
