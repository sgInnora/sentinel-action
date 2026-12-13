#!/usr/bin/env python3
"""
修复Singleton元类使用的脚本

将@Singleton装饰器模式修改为正确的元类模式：
class MyClass(metaclass=Singleton):
    ...
"""

import os
import re
import sys
from typing import Any


# 要修复的文件列表
files = [
    "core/vector_storage_monitor.py",
    "core/vector_storage_trend_analyzer.py",
    "core/vector_storage_alerting.py",
]

# 匹配模式
pattern = r"@Singleton\s+class\s+(\w+):"
replacement = r"class \1(metaclass=Singleton):"


def fix_file(file_path: Any) -> bool:
    """修复文件中的Singleton使用"""
    try:
        # 读取文件
        with open(file_path, encoding="utf-8") as f:
            content = f.read()

        # 替换模式
        new_content = re.sub(pattern, replacement, content)

        # 如果有修改，写回文件
        if new_content != content:
            with open(file_path, "w", encoding="utf-8") as f:
                f.write(new_content)
            print(f"已修复 {file_path}")
            return True
        print(f"文件 {file_path} 无需修复")
        return False

    except Exception as e:
        print(f"处理文件 {file_path} 时发生错误: {e}")
        return False


def main() -> None:
    """主函数"""
    fixed_count = 0

    for file in files:
        file_path = os.path.join(os.path.dirname(__file__), file)
        if os.path.exists(file_path):
            if fix_file(file_path):
                fixed_count += 1
        else:
            print(f"文件不存在: {file_path}")

    print(f"已修复 {fixed_count} 个文件")


if __name__ == "__main__":
    main()
