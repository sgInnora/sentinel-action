"""absorption #12+#47: Domato DOM fuzzing + r2frida DSL 模式吸收 (B 口径)

#12 Domato (Google, Apache-2.0) — DOM 感知 fuzzing (语法感知生成)
#47 r2frida (MIT) — radare2 Frida 命令 DSL
模式吸收: clean-room 实现
"""

from __future__ import annotations

import random
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional


# ======================================================================
# #12 Domato — 语法感知 DOM fuzzing
# ======================================================================


@dataclass
class GrammarRule:
    """语法规则 (Domato 语法模式)"""

    name: str  # 规则名 (如 "element", "attribute", "event")
    productions: List[str]  # 产生式 (如 ["<div>", "<span>", "<custom-elem>"])
    weight: float = 1.0  # 选择权重


class DOMGrammarFuzzer:
    """Domato 语法感知 DOM fuzzer (模式吸收 — clean-room).

    模式吸收要点:
    1. 语法规则: DOM 元素/属性/事件的语法感知生成
    2. 递归展开: 规则引用其他规则
    3. 变异: 语法树节点变异
    """

    # 内置 DOM 语法 (简化)
    GRAMMAR = {
        "element": GrammarRule(
            "element",
            [
                "<div>",
                "<span>",
                "<p>",
                "<a>",
                "<img>",
                "<svg>",
                "<iframe>",
                "<object>",
                "<embed>",
                "<canvas>",
                "<marquee>",
                "<details>",
                "<slot>",
                "<template>",
            ],
        ),
        "attribute": GrammarRule(
            "attribute",
            [
                'id="{}"',
                'class="{}"',
                'style="{}"',
                'onclick="{}"',
                'onload="{}"',
                'onerror="{}"',
                'src="{}"',
                'href="{}"',
                'data-custom="{}"',
                'contenteditable="{}"',
            ],
        ),
        "event": GrammarRule(
            "event",
            [
                "click",
                "load",
                "error",
                "mouseover",
                "focus",
                "blur",
                "input",
                "change",
                "submit",
            ],
        ),
        "js_code": GrammarRule(
            "js_code",
            [
                "alert(1)",
                "console.log('x')",
                "document.write('x')",
                "eval(atob('YWxlcnQoMSk='))",
                "this.parentNode.removeChild(this)",
                "window.location='javascript:alert(1)'",
            ],
        ),
        "css_value": GrammarRule(
            "css_value",
            [
                "red",
                "10px",
                "url(javascript:alert(1))",
                "expression(alert(1))",
                "attr(x)",
                "counter(x)",
            ],
        ),
    }

    def __init__(self, seed: Optional[int] = None) -> None:
        self.rng = random.Random(seed)

    def generate_element(self, depth: int = 0) -> str:
        """生成随机 DOM 元素 (递归)."""
        if depth > 3:
            return self.rng.choice(self.GRAMMAR["element"].productions)

        elem = self.rng.choice(self.GRAMMAR["element"].productions)
        # 随机添加属性
        if self.rng.random() < 0.7:
            attr = self.rng.choice(self.GRAMMAR["attribute"].productions)
            value = self.rng.choice(
                self.GRAMMAR["js_code"].productions + self.GRAMMAR["css_value"].productions
            )
            elem = elem[:-1] + " " + attr.format(value) + ">"

        # 递归嵌套
        if self.rng.random() < 0.3:
            child = self.generate_element(depth + 1)
            tag = elem.split()[0][1:]
            elem = elem + child + f"</{tag}>"

        return elem

    def generate_html(self, count: int = 10) -> str:
        """生成完整 HTML 文档."""
        elements = [self.generate_element() for _ in range(count)]
        body = "\n".join(elements)
        return f"<!DOCTYPE html>\n<html><body>\n{body}\n</body></html>"

    def mutate(self, html: str) -> str:
        """变异 HTML (语法树节点变异)."""
        mutations = [
            lambda s: s.replace(">", " onload='alert(1)'>", 1),  # 事件注入
            lambda s: s.replace("<", "<!--", 1),  # 注释注入
            lambda s: s + "<script>alert(1)</script>",  # 脚本追加
            lambda s: s.replace('"', "&quot;"),  # 实体编码
            lambda s: s.replace("div", "svg", 1),  # 标签替换
        ]
        mutation = self.rng.choice(mutations)
        return mutation(html)


# ======================================================================
# #47 r2frida — r2 命令 DSL
# ======================================================================


@dataclass
class R2Command:
    """r2 命令"""

    command: str  # r2 命令 (如 "aa", "pdf", "afl")
    args: List[str] = field(default_factory=list)
    description: str = ""


class R2FridaDSL:
    """r2frida 命令 DSL (模式吸收 — clean-room).

    模式吸收要点:
    1. 命令解析: r2 风格命令 → Frida 操作
    2. 模块寻址: r2 地址 → Frida 模块+偏移
    3. 输出格式: r2 风格输出
    """

    # r2 命令 → Frida 操作映射
    COMMAND_MAP = {
        "i": "get_module_info",  # 模块信息
        "ii": "get_imports",  # 导入表
        "ie": "get_exports",  # 导出表
        "is": "get_symbols",  # 符号表
        "afl": "list_functions",  # 函数列表
        "pdf": "disassemble_function",  # 反汇编
        "px": "hexdump",  # 十六进制转储
        "dm": "list_modules",  # 模块列表
        "dp": "get_process_info",  # 进程信息
        "dr": "get_registers",  # 寄存器
    }

    # Frida 操作 → 实际 JS 代码模板
    FRIDA_TEMPLATES = {
        "get_module_info": "Process.getModuleByName('{module}')",
        "get_imports": "Module.getImports('{module}')",
        "get_exports": "Module.getExports('{module}')",
        "get_symbols": "Module.getSymbols('{module}')",
        "list_functions": "Module.enumerateExports('{module}')",
        "disassemble_function": "Instruction.parse(ptr('{address}'))",
        "hexdump": "hexdump(ptr('{address}'), {{length: {length}}})",
        "list_modules": "Process.enumerateModules()",
        "get_process_info": "Process.getCurrentThreadId()",
        "get_registers": "Thread.backtrace(this.context)",
    }

    def parse_command(self, cmd_str: str) -> R2Command:
        """解析 r2 风格命令."""
        parts = cmd_str.strip().split()
        if not parts:
            return R2Command(command="", description="empty")

        cmd = parts[0]
        args = parts[1:]
        description = self.COMMAND_MAP.get(cmd, "unknown")

        return R2Command(command=cmd, args=args, description=description)

    def to_frida_script(
        self,
        r2_command: R2Command,
        module: str = "libtarget.so",
        address: str = "0x1000",
        length: int = 64,
    ) -> str:
        """将 r2 命令转换为 Frida JS 脚本."""
        frida_op = self.COMMAND_MAP.get(r2_command.command)
        if not frida_op:
            return f"// Unknown r2 command: {r2_command.command}"

        template = self.FRIDA_TEMPLATES.get(frida_op, "")
        if not template:
            return f"// No Frida template for: {frida_op}"

        script = template.format(module=module, address=address, length=length)
        return f"// r2: {r2_command.command} → {frida_op}\n{script}"

    def get_available_commands(self) -> List[Dict[str, str]]:
        """获取可用命令列表."""
        return [
            {"r2_command": cmd, "frida_op": op, "description": op.replace("_", " ")}
            for cmd, op in self.COMMAND_MAP.items()
        ]


__all__ = [
    "GrammarRule",
    "DOMGrammarFuzzer",
    "R2Command",
    "R2FridaDSL",
]
