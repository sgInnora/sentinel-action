"""
交互式Shell
---------

提供通用的命令行界面基类，支持命令注册、帮助系统和交互式输入。
"""

import cmd
import os
import sys
import threading
import time
from collections.abc import Callable
from typing import Any, Dict, List, Optional, Tuple


class ProgressSpinner:
    """进度旋转器，显示旋转动画表示进行中的操作"""

    def __init__(self, message: str = "处理中...") -> None:
        """
        初始化进度旋转器

        Args:
            message: 显示的消息
        """
        self.message = message
        self.spinning = False
        self.spinner_chars = "|/-\\"
        self.current = 0
        self.thread = None

    def spin(self) -> None:
        """旋转动画循环"""
        while self.spinning:
            sys.stdout.write(f"\r{self.message} {self.spinner_chars[self.current]} ")
            sys.stdout.flush()
            self.current = (self.current + 1) % len(self.spinner_chars)
            time.sleep(0.1)

        # 清除旋转动画
        sys.stdout.write(f"\r{' ' * (len(self.message) + 2)}\r")
        sys.stdout.flush()

    def start(self) -> None:
        """开始显示旋转动画"""
        self.spinning = True
        self.thread = threading.Thread(target=self.spin)
        self.thread.daemon = True
        self.thread.start()

    def stop(self) -> None:
        """停止旋转动画"""
        self.spinning = False
        if self.thread:
            self.thread.join()
            self.thread = None


class InteractiveShell(cmd.Cmd):
    """增强的交互式命令行界面基类"""

    PROMPT = "> "
    INTRO = "欢迎使用交互式Shell"

    def __init__(self) -> None:
        """初始化交互式Shell"""
        super().__init__()
        self.prompt = self.PROMPT
        self.intro = self.INTRO

        # 命令注册表，格式: {命令名: (处理函数, 帮助文本, 参数提示)}
        self.commands = {}

        # 默认注册help和exit命令
        self.register_command("help", self.do_help, "显示帮助信息", "[命令名]")
        self.register_command("exit", self.do_exit, "退出程序")
        self.register_command("quit", self.do_exit, "退出程序")

    def register_command(
        self, name: str, handler: Callable, help_text: str, args_hint: str = ""
    ) -> None:
        """
        注册命令

        Args:
            name: 命令名称
            handler: 处理函数
            help_text: 帮助文本
            args_hint: 参数提示
        """
        self.commands[name] = (handler, help_text, args_hint)

        # 动态添加do_*方法
        setattr(self, f"do_{name}", handler)

        # 自动处理help_*
        def help_func(self=self, help_text: Any = help_text, args_hint: Any = args_hint) -> None:
            if args_hint:
                print(f"{help_text}\n语法: {name} {args_hint}")
            else:
                print(help_text)

        setattr(self, f"help_{name}", help_func)

    def do_help(self, arg: Any) -> None:
        """显示帮助信息"""
        if arg:
            # 尝试使用注册的help_*方法
            try:
                getattr(self, f"help_{arg}")()
            except AttributeError:
                print(f"未知命令: {arg}")
        else:
            # 显示所有命令
            print("\n可用命令:")
            for name, (_, help_text, args_hint) in sorted(self.commands.items()):
                if args_hint:
                    print(f"  {name} {args_hint}: {help_text}")
                else:
                    print(f"  {name}: {help_text}")

    def do_exit(self, arg: Any) -> bool:
        """退出程序"""
        print("退出...")
        return True

    def emptyline(self) -> None:
        """处理空行输入"""
        pass

    def default(self, line: Any) -> None:
        """处理未知命令"""
        print(f"未知命令: {line}")
        print("输入'help'获取可用命令列表")

    def cmdloop(self, intro: Optional[Any] = None) -> None:
        """命令循环，带有异常处理"""
        if intro is not None:
            self.intro = intro

        if self.intro:
            print(self.intro)

        while True:
            try:
                super().cmdloop(intro="")
                break
            except KeyboardInterrupt:
                print("\n按Ctrl+D或输入'exit'退出")
            except Exception as e:
                print(f"错误: {e}")

    def precmd(self, line: Any) -> Any:
        """在执行命令前处理输入"""
        return line.strip()
