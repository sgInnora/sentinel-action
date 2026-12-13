"""
命令处理器
--------

处理和执行命令行命令。
"""

import logging
import os
import re
import shlex
from collections.abc import Callable
from typing import Any, Dict, List, Optional, Tuple, Union


# 配置日志
logger = logging.getLogger(__name__)


class CommandProcessor:
    """命令处理器，负责解析和执行命令"""

    def __init__(self) -> None:
        """初始化命令处理器"""
        self.commands = {}  # 命令注册表
        self.aliases = {}  # 命令别名
        self.history = []  # 命令历史
        self.max_history = 100  # 最大历史记录数
        self.variables = {}  # 环境变量

        # 注册内置命令
        self._register_builtin_commands()

    def register_command(
        self,
        name: str,
        handler: Callable,
        help_text: str,
        aliases: List[str] = None,
        category: str = "general",
    ):
        """
        注册命令

        Args:
            name: 命令名称
            handler: 命令处理函数
            help_text: 帮助文本
            aliases: 命令别名列表
            category: 命令类别
        """
        self.commands[name] = {
            "handler": handler,
            "help": help_text,
            "aliases": aliases or [],
            "category": category,
        }

        # 注册别名
        if aliases:
            for alias in aliases:
                self.aliases[alias] = name

        logger.debug(f"已注册命令: {name}")

    def process_command(self, command_line: str) -> Tuple[bool, str]:
        """
        处理命令行

        Args:
            command_line: 命令行文本

        Returns:
            (成功标志, 结果消息)
        """
        # 跳过空命令
        if not command_line.strip():
            return True, ""

        # 添加到历史记录
        self._add_to_history(command_line)

        # 替换环境变量
        command_line = self._replace_variables(command_line)

        try:
            # 解析命令
            parts = shlex.split(command_line)
            command_name = parts[0]
            args = parts[1:]

            # 处理别名
            if command_name in self.aliases:
                command_name = self.aliases[command_name]

            # 执行命令
            if command_name in self.commands:
                return self._execute_command(command_name, args)
            return False, f"未知命令: {command_name}，输入 'help' 获取可用命令列表"
        except Exception as e:
            logger.error(f"处理命令失败: {e}")
            return False, f"命令处理错误: {e!s}"

    def get_command_help(self, command_name: str) -> str:
        """
        获取命令帮助信息

        Args:
            command_name: 命令名称

        Returns:
            帮助信息
        """
        # 处理别名
        if command_name in self.aliases:
            command_name = self.aliases[command_name]

        if command_name in self.commands:
            cmd = self.commands[command_name]

            # 构建帮助文本
            help_text = f"命令: {command_name}\n"

            # 添加别名信息
            if cmd["aliases"]:
                help_text += f"别名: {', '.join(cmd['aliases'])}\n"

            # 添加类别
            help_text += f"类别: {cmd['category']}\n\n"

            # 添加帮助描述
            help_text += cmd["help"]

            return help_text
        return f"未知命令: {command_name}"

    def get_commands_by_category(self) -> Dict[str, List[str]]:
        """
        按类别获取命令

        Returns:
            类别到命令列表的映射
        """
        categories = {}

        for name, cmd in self.commands.items():
            category = cmd["category"]

            if category not in categories:
                categories[category] = []

            categories[category].append(name)

        # 排序每个类别下的命令
        for category in categories:
            categories[category].sort()

        return categories

    def get_history(self, limit: int = None) -> List[str]:
        """
        获取命令历史

        Args:
            limit: 限制返回的记录数

        Returns:
            命令历史列表
        """
        if limit is None or limit <= 0:
            return self.history
        return self.history[-limit:]

    def autocomplete(self, prefix: str) -> List[str]:
        """
        自动完成命令

        Args:
            prefix: 命令前缀

        Returns:
            匹配的命令列表
        """
        matches = []

        # 匹配命令名
        for cmd in self.commands:
            if cmd.startswith(prefix):
                matches.append(cmd)

        # 匹配别名
        for alias, cmd in self.aliases.items():
            if alias.startswith(prefix):
                matches.append(alias)

        # 排序并去重
        return sorted(set(matches))

    def set_variable(self, name: str, value: str) -> None:
        """
        设置环境变量

        Args:
            name: 变量名
            value: 变量值
        """
        self.variables[name] = value

    def get_variable(self, name: str) -> Optional[str]:
        """
        获取环境变量

        Args:
            name: 变量名

        Returns:
            变量值，不存在则返回 None
        """
        return self.variables.get(name)

    def _register_builtin_commands(self) -> None:
        """注册内置命令"""
        # 帮助命令
        self.register_command(
            "help",
            self._cmd_help,
            "显示帮助信息。用法: help [命令名]",
            aliases=["?"],
            category="system",
        )

        # 历史命令
        self.register_command(
            "history",
            self._cmd_history,
            "显示命令历史。用法: history [数量]",
            aliases=["hist"],
            category="system",
        )

        # 环境变量命令
        self.register_command(
            "set", self._cmd_set, "设置环境变量。用法: set 变量名 变量值", category="system"
        )

        # 显示变量命令
        self.register_command(
            "env", self._cmd_env, "显示所有环境变量。用法: env", aliases=["vars"], category="system"
        )

        # 退出命令
        self.register_command(
            "exit", self._cmd_exit, "退出程序。用法: exit", aliases=["quit", "q"], category="system"
        )

    def _execute_command(self, command_name: str, args: List[str]) -> Tuple[bool, str]:
        """
        执行命令

        Args:
            command_name: 命令名称
            args: 参数列表

        Returns:
            (成功标志, 结果消息)
        """
        # 获取命令处理函数
        handler = self.commands[command_name]["handler"]

        # 执行命令
        try:
            return handler(args)
        except Exception as e:
            logger.error(f"执行命令 {command_name} 失败: {e}")
            return False, f"命令执行错误: {e!s}"

    def _add_to_history(self, command: str) -> None:
        """
        添加命令到历史记录

        Args:
            command: 命令文本
        """
        # 跳过空命令
        if not command.strip():
            return

        # 添加到历史记录
        self.history.append(command)

        # 限制历史记录数量
        if len(self.history) > self.max_history:
            self.history = self.history[-self.max_history :]

    def _replace_variables(self, text: str) -> str:
        """
        替换文本中的环境变量

        Args:
            text: 输入文本

        Returns:
            替换后的文本
        """

        # 匹配 $变量 或 ${变量} 格式
        def replace_var(match: Any) -> Any:
            var_name = match.group(1) or match.group(2)
            return self.variables.get(var_name, match.group(0))

        # 替换变量
        return re.sub(r"\$(\w+)|\$\{([^}]+)\}", replace_var, text)

    # 内置命令处理函数

    def _cmd_help(self, args: List[str]) -> Tuple[bool, str]:
        """帮助命令处理"""
        if args:
            # 显示特定命令的帮助
            return True, self.get_command_help(args[0])
        # 显示所有命令
        categories = self.get_commands_by_category()

        help_text = "可用命令列表:\n\n"

        for category, commands in sorted(categories.items()):
            help_text += f"== {category.capitalize()} ==\n"

            for cmd in commands:
                # 添加简短描述
                short_help = self.commands[cmd]["help"].split("\n")[0]
                help_text += f"  {cmd: <15} - {short_help}\n"

            help_text += "\n"

        help_text += "输入 'help 命令名' 获取特定命令的详细帮助。"
        return True, help_text

    def _cmd_history(self, args: List[str]) -> Tuple[bool, str]:
        """历史命令处理"""
        # 解析限制数量
        limit = None
        if args and args[0].isdigit():
            limit = int(args[0])

        # 获取历史记录
        history = self.get_history(limit)

        if not history:
            return True, "历史记录为空"

        # 格式化输出
        result = "命令历史:\n\n"
        for i, cmd in enumerate(history, 1):
            result += f"{i: <5} {cmd}\n"

        return True, result

    def _cmd_set(self, args: List[str]) -> Tuple[bool, str]:
        """设置变量命令处理"""
        if len(args) < 2:
            return False, "用法错误: set 变量名 变量值"

        name = args[0]
        value = " ".join(args[1:])

        self.set_variable(name, value)
        return True, f"已设置变量 {name}={value}"

    def _cmd_env(self, args: List[str]) -> Tuple[bool, str]:
        """环境变量命令处理"""
        if not self.variables:
            return True, "没有设置的环境变量"

        result = "环境变量:\n\n"
        for name, value in sorted(self.variables.items()):
            result += f"{name}={value}\n"

        return True, result

    def _cmd_exit(self, args: List[str]) -> Tuple[bool, str]:
        """退出命令处理"""
        return False, "exit"  # 特殊返回值，由调用者处理
