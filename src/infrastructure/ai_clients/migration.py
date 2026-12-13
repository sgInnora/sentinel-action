#!/usr/bin/env python3
"""
AI服务迁移辅助模块
---------------

帮助用户从旧版AI服务API迁移到新版统一API。
"""

import argparse
import ast
import logging
import os
import re
import sys
from typing import Any, Dict, List, Set, Tuple


# 配置日志
logging.basicConfig(level=logging.INFO, format="%(asctime)s - %(levelname)s - %(message)s")
logger = logging.getLogger(__name__)


def analyze_import_usage(file_path: str) -> Dict[str, Set[str]]:
    """
    分析文件中的旧API导入和使用

    Args:
        file_path: 要分析的文件路径

    Returns:
        包含导入和使用信息的字典
    """
    with open(file_path, encoding="utf-8") as f:
        try:
            content = f.read()
        except UnicodeDecodeError:
            logger.warning(f"Cannot decode {file_path}, skipping")
            return {"imports": set(), "usage": set()}

    # 分析Python代码
    try:
        tree = ast.parse(content)
    except SyntaxError as e:
        logger.warning(f"Syntax error in {file_path}: {e}, skipping")
        return {"imports": set(), "usage": set()}

    imports = set()
    usage = set()
    import_aliases = {}  # 跟踪导入别名

    # 查找导入
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for name in node.names:
                if name.name.startswith("src.ai_services"):
                    imports.add(name.name)
                    if name.asname:
                        import_aliases[name.asname] = name.name

        elif isinstance(node, ast.ImportFrom):
            if node.module and node.module.startswith("src.ai_services"):
                for name in node.names:
                    imports.add(f"{node.module}.{name.name}")
                    if name.asname:
                        import_aliases[name.asname] = f"{node.module}.{name.name}"

    # 查找使用
    for node in ast.walk(tree):
        if isinstance(node, ast.Call):
            func = node.func
            if isinstance(func, ast.Name) and func.id == "AIServiceFactory":
                usage.add("AIServiceFactory.create_service")
            elif isinstance(func, ast.Attribute) and isinstance(func.value, ast.Name):
                if func.value.id == "AIServiceFactory":
                    usage.add(f"AIServiceFactory.{func.attr}")
                # 检查别名
                elif func.value.id in import_aliases:
                    orig_name = import_aliases[func.value.id]
                    if orig_name.endswith("AIServiceFactory"):
                        usage.add(f"AIServiceFactory.{func.attr}")

        # 查找类继承
        elif isinstance(node, ast.ClassDef):
            for base in node.bases:
                if isinstance(base, ast.Name) and base.id == "AIService":
                    usage.add("AIService (class inheritance)")
                elif isinstance(base, ast.Attribute) and isinstance(base.value, ast.Name):
                    if base.attr == "AIService":
                        usage.add("AIService (class inheritance)")

    return {"imports": imports, "usage": usage}


def suggest_migration(analysis: Dict[str, Set[str]]) -> List[Dict[str, str]]:
    """
    根据分析结果提供迁移建议

    Args:
        analysis: 分析结果

    Returns:
        迁移建议列表
    """
    suggestions = []

    # 导入迁移建议
    for imp in analysis["imports"]:
        if "ai_service_factory" in imp:
            suggestions.append(
                {"type": "import", "old": imp, "new": imp.replace("src.ai_services", "src.ai.core")}
            )
        elif "AIService" in imp and "factory" not in imp.lower():
            suggestions.append({"type": "import", "old": imp, "new": "src.ai.core.base.AIService"})

    # 使用迁移建议
    for use in analysis["usage"]:
        if use == "AIServiceFactory.create_service":
            suggestions.append(
                {
                    "type": "usage",
                    "old": use,
                    "new": "AIServiceFactory.create_service",
                    "note": "参数名可能不同，新API支持更多选项如task_complexity, enable_knowledge_enhancement等",
                }
            )
        elif "AIService" in use and "inheritance" in use:
            suggestions.append(
                {
                    "type": "usage",
                    "old": use,
                    "new": "src.ai.core.base.AIService",
                    "note": "继承自新的基类需要实现更多方法，包括analyze_binary, generate_security_report等",
                }
            )

    return suggestions


def analyze_file_content(file_path: str) -> List[Dict[str, Any]]:
    """
    分析文件内容中的API使用模式

    Args:
        file_path: 要分析的文件路径

    Returns:
        API使用信息列表
    """
    api_usages = []

    with open(file_path, encoding="utf-8") as f:
        try:
            content = f.read()
        except UnicodeDecodeError:
            return []

    # 查找create_service调用
    create_service_pattern = r"AIServiceFactory\.create_service\((.*?)\)"
    matches = re.findall(create_service_pattern, content, re.DOTALL)

    for match in matches:
        # 解析参数
        args = match.strip()
        if args:
            api_usages.append(
                {
                    "type": "create_service",
                    "arguments": args,
                    "line_context": find_line_context(content, match),
                }
            )

    # 查找generate_response调用
    response_pattern = r"\.generate_response\((.*?)\)"
    matches = re.findall(response_pattern, content, re.DOTALL)

    for match in matches:
        api_usages.append(
            {
                "type": "generate_response",
                "arguments": match.strip(),
                "line_context": find_line_context(content, match),
            }
        )

    # 查找analyze_code调用
    analyze_pattern = r"\.analyze_code\((.*?)\)"
    matches = re.findall(analyze_pattern, content, re.DOTALL)

    for match in matches:
        api_usages.append(
            {
                "type": "analyze_code",
                "arguments": match.strip(),
                "line_context": find_line_context(content, match),
            }
        )

    return api_usages


def find_line_context(content: str, match_text: str, context_lines: int = 2) -> str:
    """
    查找匹配文本周围的上下文行

    Args:
        content: 文件内容
        match_text: 匹配的文本
        context_lines: 上下文行数

    Returns:
        包含上下文的字符串
    """
    lines = content.split("\n")
    for i, line in enumerate(lines):
        if match_text in line:
            start = max(0, i - context_lines)
            end = min(len(lines), i + context_lines + 1)
            return "\n".join(lines[start:end])
    return ""


def migrate_project(project_dir: str, dry_run: bool = True) -> Dict[str, Any]:
    """
    分析并可选地迁移整个项目

    Args:
        project_dir: 项目目录
        dry_run: 是否仅分析而不修改文件

    Returns:
        分析和迁移结果
    """
    results = {"files_analyzed": 0, "files_with_old_api": 0, "files_migrated": 0, "details": []}

    for root, _, files in os.walk(project_dir):
        # 跳过venv, dist和其他常见的非源码目录
        if any(skip_dir in root for skip_dir in ["/venv/", "/dist/", "/node_modules/", "/.git/"]):
            continue

        for file in files:
            if file.endswith(".py"):
                full_path = os.path.join(root, file)

                try:
                    analysis = analyze_import_usage(full_path)
                    results["files_analyzed"] += 1

                    if analysis["imports"] or analysis["usage"]:
                        results["files_with_old_api"] += 1
                        suggestions = suggest_migration(analysis)

                        # 详细分析API使用
                        api_usages = analyze_file_content(full_path)

                        file_result = {
                            "file": full_path,
                            "analysis": analysis,
                            "suggestions": suggestions,
                            "api_usages": api_usages,
                        }

                        # 执行实际迁移
                        if not dry_run and suggestions:
                            migrated = perform_migration(full_path, suggestions)
                            if migrated:
                                results["files_migrated"] += 1
                                file_result["migrated"] = True

                        results["details"].append(file_result)
                except Exception as e:
                    logger.error(f"Error analyzing {full_path}: {e}")
                    results["details"].append({"file": full_path, "error": str(e)})

    return results


def perform_migration(file_path: str, suggestions: List[Dict[str, str]]) -> bool:
    """
    执行实际迁移，修改文件

    Args:
        file_path: 文件路径
        suggestions: 迁移建议列表

    Returns:
        是否成功迁移
    """
    with open(file_path, encoding="utf-8") as f:
        try:
            content = f.read()
        except UnicodeDecodeError:
            logger.warning(f"Cannot decode {file_path} for migration")
            return False

    modified = False

    # 执行导入替换
    for suggestion in suggestions:
        if suggestion["type"] == "import":
            old_import = suggestion["old"]
            new_import = suggestion["new"]

            # 替换基于模块的导入
            if "." in old_import:
                module, item = old_import.rsplit(".", 1)
                pattern = rf"from {module} import {item}"
                replacement = f"from {new_import.rsplit('.', 1)[0]} import {item}"
                new_content = re.sub(pattern, replacement, content)
                if new_content != content:
                    content = new_content
                    modified = True

            # 替换直接导入
            pattern = rf"import {old_import}"
            replacement = f"import {new_import}"
            new_content = re.sub(pattern, replacement, content)
            if new_content != content:
                content = new_content
                modified = True

    # 保存修改
    if modified:
        # 创建备份
        backup_path = f"{file_path}.bak"
        with open(backup_path, "w", encoding="utf-8") as f:
            f.write(content)

        # 写入新内容
        with open(file_path, "w", encoding="utf-8") as f:
            f.write(content)

        logger.info(f"Migrated {file_path} (backup at {backup_path})")

    return modified


def print_migration_report(results: Dict[str, Any]) -> None:
    """
    打印迁移分析报告

    Args:
        results: 迁移分析结果
    """
    print("\n迁移分析报告:")
    print("-------------------")
    print(f"分析的文件数: {results['files_analyzed']}")
    print(f"使用旧API的文件数: {results['files_with_old_api']}")
    if "files_migrated" in results:
        print(f"已迁移的文件数: {results['files_migrated']}")
    print("\n详细信息:")

    for detail in results["details"]:
        if "error" in detail:
            print(f"错误: {detail['file']} - {detail['error']}")
            continue

        print(f"\n文件: {detail['file']}")
        print(
            f"  导入: {', '.join(detail['analysis']['imports']) if detail['analysis']['imports'] else '无'}"
        )
        print(
            f"  使用: {', '.join(detail['analysis']['usage']) if detail['analysis']['usage'] else '无'}"
        )

        if detail.get("api_usages"):
            print("  API用法:")
            for usage in detail["api_usages"][:3]:  # 限制显示数量
                print(
                    f"    - {usage['type']}: {usage['arguments'][:50]}{'...' if len(usage['arguments']) > 50 else ''}"
                )
            if len(detail["api_usages"]) > 3:
                print(f"    ... 还有 {len(detail['api_usages']) - 3} 个用法")

        if detail.get("suggestions"):
            print("  建议:")
            for suggestion in detail["suggestions"]:
                print(f"    - 将 {suggestion['old']} 替换为 {suggestion['new']}")
                if "note" in suggestion:
                    print(f"      注意: {suggestion['note']}")


def main() -> int:
    """命令行入口点"""
    parser = argparse.ArgumentParser(description="AI服务API迁移工具")
    parser.add_argument(
        "action",
        choices=["analyze", "migrate"],
        help="要执行的操作：analyze (仅分析) 或 migrate (分析并迁移)",
    )
    parser.add_argument("project_dir", help="项目目录路径")
    parser.add_argument("--verbose", "-v", action="store_true", help="启用详细输出")

    args = parser.parse_args()

    # 设置日志级别
    if args.verbose:
        logging.getLogger().setLevel(logging.DEBUG)

    print(f"开始{'迁移' if args.action == 'migrate' else '分析'} {args.project_dir}...")

    # 执行操作
    if args.action == "analyze":
        results = migrate_project(args.project_dir, dry_run=True)
    else:  # migrate
        results = migrate_project(args.project_dir, dry_run=False)

    # 打印报告
    print_migration_report(results)

    return 0


if __name__ == "__main__":
    sys.exit(main())
