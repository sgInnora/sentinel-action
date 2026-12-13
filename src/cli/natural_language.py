"""
自然语言命令行界面
--------------

使用自然语言处理用户请求的命令行工具。
"""

import argparse
import logging
import os
import sys
import time
from typing import Any, Dict, List, Optional, Tuple

from ..ai.learning.gdb_analyzer import GdbAnalyzer
from .interactive_shell import InteractiveShell, ProgressSpinner


# 配置日志
logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s - %(name)s - %(levelname)s - %(message)s",
    handlers=[
        logging.StreamHandler(),
        logging.FileHandler(os.path.join("logs", "nl_cli.log"), "a"),
    ],
)

logger = logging.getLogger("nl-cli")


class NaturalLanguageCLI(InteractiveShell):
    """自然语言命令行界面，支持使用自然语言描述任务"""

    PROMPT = "sentinel> "
    INTRO = """
=== Innora Sentinel 自然语言接口 ===
使用自然语言描述您想要执行的安全分析任务。
输入'help'查看可用命令，'exit'退出。
    """

    def __init__(
        self, claude_api_key: Optional[str] = None, claude_model: str = "claude-3.5-sonnet-20240620"
    ):
        """
        初始化自然语言CLI

        Args:
            claude_api_key: Claude API密钥
            claude_model: Claude模型名称
        """
        super().__init__()

        # 初始化GDB分析器（用于AI处理）
        self.analyzer = GdbAnalyzer(claude_api_key=claude_api_key, claude_model=claude_model)

        # 注册命令
        self._register_commands()

        # 设置
        self.settings = {
            "output_dir": os.path.join("results", "nl_cli"),
            "verbose": False,
            "auto_save": True,
        }

        # 创建输出目录
        os.makedirs(self.settings["output_dir"], exist_ok=True)

    def _register_commands(self) -> None:
        """注册所有命令"""
        self.register_command(
            "analyze", self.do_analyze, "使用自然语言描述分析任务", "<自然语言描述>"
        )
        self.register_command("settings", self.do_settings, "查看或更改设置", "[设置名称] [新值]")

    def default(self, line: Any) -> None:
        """处理未注册的命令作为自然语言输入"""
        # 将任何未知命令视为自然语言分析请求
        if line and not line.startswith("do_"):
            self.do_analyze(line)
        else:
            super().default(line)

    def do_analyze(self, args: Any) -> None:
        """使用自然语言处理分析请求"""
        if not args.strip():
            print("请提供分析任务的描述")
            return

        query = args.strip()

        try:
            # 显示处理中
            spinner = ProgressSpinner("正在处理请求...")
            spinner.start()

            # 向Claude发送请求
            system_prompt = """你是Innora Sentinel安全分析系统的自然语言接口。
你的任务是理解用户的安全分析请求，并将其转换为系统可执行的命令和相关参数。

可用的命令:
1. ai_debug analyze <文件路径> [上下文文件路径] - 分析调试输出文件
2. ai_debug tune [样本数量=20] - 微调Ollama模型
3. ai_debug compare <文件路径> [上下文文件路径] - 比较Claude和Ollama分析结果
4. ai_debug learning_cycle [迭代次数=3] [每次样本数=5] - 运行完整学习周期

请根据用户的自然语言描述，推断他们想要执行的命令，返回:
1. 最匹配的命令
2. 相应的参数
3. 简短的解释
4. 可能需要的额外信息

以JSON格式返回:
{
  "command": "推荐的命令",
  "parameters": "参数字符串",
  "explanation": "命令解释",
  "requirements": ["额外需要的信息"]
}
"""

            user_prompt = f'请处理这个安全分析请求："{query}"'

            # 创建消息
            messages = [
                {"role": "system", "content": system_prompt},
                {"role": "user", "content": user_prompt},
            ]

            # 调用Claude
            response = self.analyzer.learning_manager.claude_provider.chat(
                messages, self.analyzer.learning_manager.claude_model
            )

            spinner.stop()

            # 解析响应
            content = response.content

            # 提取JSON
            import json
            import re

            json_match = re.search(r"\{[\s\S]*\}", content)
            if json_match:
                try:
                    result = json.loads(json_match.group(0))

                    # 显示解释
                    print(f"\n{result.get('explanation', '未提供解释')}")

                    # 显示推荐的命令
                    command = result.get("command", "")
                    parameters = result.get("parameters", "")

                    if command:
                        print(f"\n推荐的命令: {command} {parameters}")

                        # 检查是否有其他需要的信息
                        requirements = result.get("requirements", [])
                        if requirements:
                            print("\n需要的额外信息:")
                            for req in requirements:
                                print(f"- {req}")

                        # 询问是否执行
                        execute = input("\n是否执行此命令? (y/n): ").lower().startswith("y")

                        if execute:
                            print(f"\n执行: {command} {parameters}")

                            # 执行命令（此处简化为终端执行，实际可能需要更复杂的集成）
                            if command.startswith("ai_debug"):
                                # 调用ai_debug.py
                                cmd_parts = command.split()
                                if len(cmd_parts) > 1:
                                    subcmd = cmd_parts[1]

                                    # 构建命令
                                    import shlex
                                    import subprocess

                                    cmd_args = [
                                        "python",
                                        "-m",
                                        "src.cli.ai_debug",
                                        subcmd,
                                    ] + shlex.split(parameters)

                                    # 执行
                                    try:
                                        subprocess.run(cmd_args)
                                    except Exception as e:
                                        print(f"执行命令失败: {e}")
                            else:
                                print(f"不支持的命令: {command}")
                    else:
                        print("无法确定合适的命令")

                except json.JSONDecodeError:
                    print("无法解析响应")
                    if self.settings["verbose"]:
                        print("原始响应:")
                        print(content)
            else:
                # 直接显示响应
                print(content)

        except Exception as e:
            if spinner:
                spinner.stop()
            print(f"处理请求失败: {e}")
            logger.exception("处理自然语言请求失败")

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
        else:
            self.settings[setting_name] = new_value

        print(f"设置已更新: {setting_name} = {self.settings[setting_name]}")


def parse_args() -> Any:
    """解析命令行参数"""
    parser = argparse.ArgumentParser(description="自然语言命令行界面")

    parser.add_argument("-q", "--query", type=str, help="自然语言查询")
    parser.add_argument(
        "--claude-model", type=str, default="claude-3.5-sonnet-20240620", help="使用的Claude模型"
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
        print("错误: 未设置ANTHROPIC_API_KEY环境变量")
        return 1

    # 创建CLI
    cli = NaturalLanguageCLI(claude_api_key=claude_api_key, claude_model=args.claude_model)

    # 设置选项
    if args.verbose:
        cli.settings["verbose"] = True

    if args.output_dir:
        output_dir = os.path.abspath(args.output_dir)
        os.makedirs(output_dir, exist_ok=True)
        cli.settings["output_dir"] = output_dir

    # 处理单个查询或启动交互式模式
    if args.query:
        cli.do_analyze(args.query)
        return 0

    # 启动交互式shell
    cli.cmdloop()
    return 0


if __name__ == "__main__":
    sys.exit(main())
