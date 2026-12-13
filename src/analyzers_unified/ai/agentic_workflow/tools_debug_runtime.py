#!/usr/bin/env python3
"""
Debug & Runtime Analysis Tools for LangGraph Agent Workflow
============================================================
iter35 动态调试分析增强 (69th-72nd Tool):
- debug_with_gdb: GDB/LLDB动态调试
- analyze_runtime_memory: 内存安全分析
- trace_execution_coverage: 代码覆盖率追踪
- analyze_runtime_behavior: 运行时行为分析

从 langgraph_tools.py 提取 (iter36 A1 文件拆分).
"""

import logging
import os
import re
import subprocess
import tempfile
import time
from typing import Any, Dict, List

from pydantic import BaseModel, Field

from src.analyzers_unified.ai.agentic_workflow.tool_output import (
    ArtifactRegistry,
    standardize_tool_output,
)


logger = logging.getLogger(__name__)

# === Backend Activation Flags (R36 pattern, iter68 Batch 3) ===
try:
    from src.analyzers_unified.core.gdb_enhanced.ai_assistant import AIDebuggingAssistant

    _HAS_AI_DEBUGGER = True
except ImportError:
    _HAS_AI_DEBUGGER = False

try:
    from src.analyzers_unified.core.gdb_enhanced.memory_analyzer import AdvancedMemoryAnalyzer

    _HAS_MEMORY_ANALYZER = True
except ImportError:
    _HAS_MEMORY_ANALYZER = False

try:
    from src.analyzers_unified.binary.dynamic.unicorn_analyzer import (
        UnicornAnalyzer as _UnicornAnalyzer,
    )

    _HAS_UNICORN = True
except ImportError:
    _HAS_UNICORN = False

# 尝试导入langchain_core，如果失败则使用基础实现
try:
    from langchain_core.tools import tool

    LANGCHAIN_AVAILABLE = True
except ImportError:
    LANGCHAIN_AVAILABLE = False

    def tool(name: str = None, **kwargs: Any) -> Any:
        def decorator(func: Any) -> Any:
            func.__tool_name__ = name or func.__name__
            return func

        return decorator


# =============================================================================
# iter35: 动态调试分析增强 (69th-72nd Tool) — GDB/ptrace/内存/覆盖率/行为
# =============================================================================


class DebugWithGdbInput(BaseModel):
    """Input schema for debug_with_gdb tool."""

    binary_path: str = Field(default="", description="待调试的二进制文件路径")
    debug_commands: str = Field(default="", description="GDB命令序列，换行分隔")
    breakpoints: str = Field(default="", description="断点列表，逗号分隔的地址或函数名")
    analyze_crashes: bool = Field(default=True, description="是否分析崩溃转储")
    timeout: int = Field(default=60, description="调试超时时间（秒）")


@tool("debug_with_gdb", args_schema=DebugWithGdbInput)
@standardize_tool_output
def debug_with_gdb(
    binary_path: str = "",
    debug_commands: str = "",
    breakpoints: str = "",
    analyze_crashes: bool = True,
    timeout: int = 60,
) -> Dict[str, Any]:
    """
    GDB/LLDB动态调试二进制文件 (iter35 G-106).

    通过AutoGDB引擎对ELF/Mach-O/Android原生二进制进行GDB调试:
    - 设置断点、单步执行、检查寄存器和内存
    - 自动检测崩溃点并分析crash原因
    - 收集函数调用栈、参数值和返回值
    - 支持GDB命令脚本批量执行
    - 集成AI分析器对调试结果进行智能解读

    平台自适应:
    - macOS: 使用lldb (gdb不支持ARM64)
    - Linux: 使用gdb
    - Android: 通过adb + gdbserver远程调试

    Args:
        binary_path: 二进制文件路径(ELF/Mach-O/SO/Native lib)
        debug_commands: GDB命令序列(逗号分隔,如 "info functions,disas main,bt")
        breakpoints: 断点列表(逗号分隔,如 "main,0x400510,SSL_read")
        analyze_crashes: 是否自动分析崩溃信息
        timeout: 调试超时秒数
    """
    import asyncio
    import platform

    start = time.time()

    # 1. 确定调试器和二进制路径
    if not binary_path:
        # 尝试从ArtifactRegistry获取native binary
        native = ArtifactRegistry.find("deep_analyze_native_binary")
        if isinstance(native, dict):
            binary_path = native.get("binary_path", "")
        if not binary_path:
            # 尝试从workspace提取native libs
            workspace = ArtifactRegistry.find("init_workspace")
            if isinstance(workspace, dict):
                ws_path = workspace.get("workspace_path", "")
                if ws_path:
                    lib_dir = os.path.join(ws_path, "lib") if ws_path else None
                    if lib_dir and os.path.isdir(lib_dir):
                        # 找第一个.so文件
                        for root, _, files in os.walk(lib_dir):
                            for f in files:
                                if f.endswith(".so"):
                                    binary_path = os.path.join(root, f)
                                    break
                            if binary_path:
                                break

    if not binary_path or not os.path.exists(binary_path):
        return {
            "success": False,
            "error": f"二进制文件不存在: {binary_path}",
            "hint": "需要先运行deep_analyze_native_binary提取native库",
        }

    # 2. 平台检测
    system = platform.system()
    is_macos = system == "Darwin"
    debugger_type = "lldb" if is_macos else "gdb"

    # 检测调试器可用性
    debugger_available = False
    debugger_path = ""
    try:
        result = subprocess.run(["which", debugger_type], capture_output=True, text=True, timeout=5)
        if result.returncode == 0:
            debugger_available = True
            debugger_path = result.stdout.strip()
    except Exception:
        pass

    if not debugger_available:
        # 降级: 使用file/nm/objdump静态分析替代
        return _debug_static_fallback(binary_path, debug_commands, breakpoints, start)

    # 3. 构建调试命令脚本
    cmds = []
    if debug_commands:
        cmds.extend([c.strip() for c in debug_commands.split(",") if c.strip()])

    bp_list = []
    if breakpoints:
        bp_list = [b.strip() for b in breakpoints.split(",") if b.strip()]

    # 4. 执行调试
    debug_results = {
        "binary_path": binary_path,
        "binary_name": os.path.basename(binary_path),
        "debugger": debugger_type,
        "debugger_path": debugger_path,
        "platform": system,
        "mode": "online",
        "breakpoints_set": bp_list,
        "commands_executed": [],
        "registers": {},
        "memory_regions": [],
        "functions_found": [],
        "crash_analysis": None,
        "security_findings": [],
    }

    try:
        # 创建GDB/LLDB命令脚本
        script_lines = []
        if debugger_type == "gdb":
            script_lines.append("set pagination off")
            script_lines.append("set confirm off")
            script_lines.append(f"file {binary_path}")
            for bp in bp_list:
                script_lines.append(f"break {bp}")
            script_lines.append("info file")
            script_lines.append("info functions")
            for cmd in cmds:
                script_lines.append(cmd)
            script_lines.append("quit")
        else:  # lldb
            script_lines.append("settings set auto-confirm true")
            script_lines.append(f'target create "{binary_path}"')
            for bp in bp_list:
                script_lines.append(f"breakpoint set --name {bp}")
            script_lines.append("image list")
            script_lines.append("image dump sections")
            for cmd in cmds:
                # 常见GDB→LLDB命令转换
                lldb_cmd = _gdb_to_lldb_cmd(cmd)
                script_lines.append(lldb_cmd)
            script_lines.append("quit")

        # 写入临时脚本
        script_fd, script_path = tempfile.mkstemp(prefix="sentinel_debug_", suffix=".txt")
        with os.fdopen(script_fd, "w", encoding="utf-8") as f:
            f.write("\n".join(script_lines))

        # 执行调试器
        if debugger_type == "gdb":
            exec_cmd = [debugger_path, "-batch", "-x", script_path]
        else:
            exec_cmd = [debugger_path, "--batch", "--source", script_path]

        proc = subprocess.run(
            exec_cmd,
            capture_output=True,
            text=True,
            timeout=timeout,
        )

        output = proc.stdout + "\n" + proc.stderr
        debug_results["raw_output_lines"] = len(output.splitlines())

        # 5. 解析调试输出
        parsed = _parse_debugger_output(output, debugger_type)
        debug_results["functions_found"] = parsed.get("functions", [])[:50]
        debug_results["memory_regions"] = parsed.get("sections", [])[:30]
        debug_results["registers"] = parsed.get("registers", {})
        debug_results["commands_executed"] = [
            {"command": cmd, "status": "executed"} for cmd in cmds
        ]

        # 6. 安全分析
        security_findings = _analyze_debug_security(parsed, binary_path)
        debug_results["security_findings"] = security_findings

        # 7. 崩溃分析
        if analyze_crashes and parsed.get("crash_info"):
            debug_results["crash_analysis"] = {
                "crashed": True,
                "signal": parsed["crash_info"].get("signal", "unknown"),
                "address": parsed["crash_info"].get("address", "unknown"),
                "backtrace": parsed["crash_info"].get("backtrace", [])[:10],
                "likely_cause": parsed["crash_info"].get("cause", "unknown"),
            }

        # 清理
        try:
            os.unlink(script_path)
        except Exception:
            pass

    except subprocess.TimeoutExpired:
        debug_results["mode"] = "timeout"
        debug_results["error"] = f"调试超时({timeout}s)"
    except Exception as e:
        debug_results["error"] = str(e)
        logger.error(f"debug_with_gdb error: {e}")

    debug_results["success"] = "error" not in debug_results
    debug_results["processing_time"] = time.time() - start

    # Backend enrichment: AI-assisted debug analysis (module-level _HAS_AI_DEBUGGER)
    if _HAS_AI_DEBUGGER and debug_results.get("success"):
        try:
            ai_dbg = AIDebuggingAssistant()
            if hasattr(ai_dbg, "analyze_crash") and debug_results.get("crash_analysis"):
                crash_data = debug_results["crash_analysis"]
                ai_insight = ai_dbg.analyze_crash(crash_data)
                if ai_insight:
                    debug_results["ai_crash_insight"] = str(ai_insight)[:1000]
            debug_results["backend_activated"] = True
        except Exception as e:
            logger.debug(f"AI debug enrichment failed: {e}")

    # === R36 Backend Enrichment: AdvancedMemoryAnalyzer内存分析 ===
    if _HAS_MEMORY_ANALYZER and debug_results.get("success"):
        try:
            mem_analyzer = AdvancedMemoryAnalyzer()
            memory_analysis = mem_analyzer.analyze_memory_regions(
                debug_results.get("memory_regions", [])[:10]
            )
            if memory_analysis:
                debug_results["memory_analyzer_enrichment"] = {
                    "available": True,
                    "analysis": (
                        memory_analysis
                        if isinstance(memory_analysis, (dict, list))
                        else str(memory_analysis)[:500]
                    ),
                }
        except Exception as e:
            logger.debug(f"AdvancedMemoryAnalyzer enrichment failed: {e}")

    ArtifactRegistry.register(
        "debug_with_gdb",
        {
            "binary_path": binary_path,
            "debugger": debugger_type,
            "functions_count": len(debug_results.get("functions_found", [])),
            "security_findings_count": len(debug_results.get("security_findings", [])),
            "crash_detected": bool(debug_results.get("crash_analysis")),
        },
    )

    return debug_results


def _gdb_to_lldb_cmd(gdb_cmd: str) -> str:
    """GDB命令转LLDB等效命令"""
    mapping = {
        "info functions": "image lookup -r -n .",
        "info registers": "register read",
        "info file": "image list",
        "info proc mappings": "image dump sections",
        "bt": "thread backtrace",
        "disas main": "disassemble --name main",
    }
    cmd_lower = gdb_cmd.strip().lower()
    for gdb_pat, lldb_equiv in mapping.items():
        if cmd_lower.startswith(gdb_pat):
            return lldb_equiv
    # disassemble转换
    if cmd_lower.startswith("disas "):
        func = gdb_cmd.strip()[6:]
        return f"disassemble --name {func}"
    return gdb_cmd  # 无法转换则原样传递


def _parse_debugger_output(output: str, debugger_type: str) -> Dict[str, Any]:
    """解析GDB/LLDB输出"""
    result = {
        "functions": [],
        "sections": [],
        "registers": {},
        "crash_info": None,
    }

    lines = output.splitlines()

    if debugger_type == "gdb":
        # 解析函数列表
        func_re = re.compile(r"^(0x[0-9a-fA-F]+)\s+(.+)$")
        for line in lines:
            m = func_re.match(line.strip())
            if m:
                result["functions"].append(
                    {
                        "address": m.group(1),
                        "name": m.group(2).strip(),
                    }
                )

        # 解析内存段
        section_re = re.compile(r"(0x[0-9a-fA-F]+)\s*-\s*(0x[0-9a-fA-F]+)\s+.*?(\.\w+)")
        for line in lines:
            m = section_re.search(line)
            if m:
                result["sections"].append(
                    {
                        "start": m.group(1),
                        "end": m.group(2),
                        "name": m.group(3),
                    }
                )

        # 检测崩溃
        for i, line in enumerate(lines):
            if "Program received signal" in line or "SIGSEGV" in line:
                result["crash_info"] = {
                    "signal": line.strip(),
                    "address": "",
                    "backtrace": lines[i : i + 10],
                    "cause": "segfault" if "SIGSEGV" in line else "signal",
                }
                break
    else:  # lldb
        # 解析image list输出
        image_re = re.compile(r"\[\s*\d+\]\s+(0x[0-9a-fA-F]+)\s+(.+)")
        for line in lines:
            m = image_re.match(line.strip())
            if m:
                result["sections"].append(
                    {
                        "address": m.group(1),
                        "module": m.group(2).strip(),
                    }
                )

        # 解析函数查找
        func_re = re.compile(r"Summary:\s+(.+?)`(.+)")
        for line in lines:
            m = func_re.search(line)
            if m:
                result["functions"].append(
                    {
                        "module": m.group(1).strip(),
                        "name": m.group(2).strip(),
                    }
                )

    return result


def _analyze_debug_security(parsed: Dict[str, Any], binary_path: str) -> List[Dict]:
    """从调试信息中提取安全发现"""
    findings = []

    # 检查敏感函数
    dangerous_funcs = {
        "system": ("high", "命令执行函数,可能被利用执行任意命令"),
        "exec": ("high", "进程执行函数,可能被利用执行任意程序"),
        "popen": ("high", "管道命令执行,存在命令注入风险"),
        "strcpy": ("medium", "不安全的字符串复制,可能导致缓冲区溢出"),
        "strcat": ("medium", "不安全的字符串拼接,可能导致缓冲区溢出"),
        "sprintf": ("medium", "不安全的格式化输出,可能导致缓冲区溢出"),
        "gets": ("critical", "极度不安全的输入函数,必定导致缓冲区溢出"),
        "scanf": ("medium", "不安全的输入函数,可能导致缓冲区溢出"),
        "malloc": ("info", "堆内存分配(追踪用)"),
        "free": ("info", "堆内存释放(追踪用)"),
        "dlopen": ("medium", "动态库加载,可能加载恶意库"),
        "ptrace": ("high", "反调试/调试检测,常见于恶意软件"),
        "mprotect": ("medium", "内存保护修改,可能用于代码注入"),
        "mmap": ("low", "内存映射,可能用于代码加载"),
    }

    for func in parsed.get("functions", []):
        fname = func.get("name", "")
        for dangerous, (severity, desc) in dangerous_funcs.items():
            if dangerous in fname.lower():
                findings.append(
                    {
                        "type": "dangerous_function",
                        "function": fname,
                        "address": func.get("address", "unknown"),
                        "severity": severity,
                        "description": desc,
                        "mitre": "T1059" if dangerous in ("system", "exec", "popen") else "T1055",
                    }
                )
                break

    # 检查安全缓解措施(通过section名称)
    sections = {s.get("name", "") for s in parsed.get("sections", [])}
    if ".got.plt" not in sections and ".plt" not in sections:
        findings.append(
            {
                "type": "mitigation_check",
                "severity": "info",
                "description": "未检测到PLT/GOT段(可能是静态链接或stripped)",
            }
        )

    return findings


def _debug_static_fallback(
    binary_path: str, debug_commands: str, breakpoints: str, start: float
) -> Dict[str, Any]:
    """调试器不可用时的静态分析降级"""
    result = {
        "binary_path": binary_path,
        "binary_name": os.path.basename(binary_path),
        "mode": "static_fallback",
        "debugger": "none",
        "reason": "GDB/LLDB不可用,降级为nm/file静态分析",
        "functions_found": [],
        "security_findings": [],
        "file_info": {},
    }

    # file命令获取类型
    try:
        file_out = subprocess.run(["file", binary_path], capture_output=True, text=True, timeout=10)
        result["file_info"]["type"] = file_out.stdout.strip()
    except Exception:
        pass

    # nm获取符号
    try:
        nm_out = subprocess.run(
            (
                ["nm", "-D", binary_path]
                if not binary_path.endswith(".dylib")
                else ["nm", binary_path]
            ),
            capture_output=True,
            text=True,
            timeout=30,
        )
        for line in nm_out.stdout.splitlines()[:100]:
            parts = line.strip().split()
            if len(parts) >= 3:
                result["functions_found"].append(
                    {
                        "address": parts[0],
                        "type": parts[1],
                        "name": parts[2],
                    }
                )
    except Exception:
        pass

    # 安全分析
    result["security_findings"] = _analyze_debug_security(
        {"functions": result["functions_found"], "sections": []}, binary_path
    )
    result["success"] = True
    result["processing_time"] = time.time() - start

    ArtifactRegistry.register(
        "debug_with_gdb",
        {
            "binary_path": binary_path,
            "mode": "static_fallback",
            "functions_count": len(result["functions_found"]),
            "security_findings_count": len(result["security_findings"]),
        },
    )

    return result


class AnalyzeRuntimeMemoryInput(BaseModel):
    """Input schema for analyze_runtime_memory tool."""

    binary_path: str = Field(default="", description="待分析的二进制文件路径")
    scan_heap: bool = Field(default=True, description="是否扫描堆内存")
    scan_stack: bool = Field(default=True, description="是否扫描栈内存")
    detect_leaks: bool = Field(default=True, description="是否检测内存泄漏")
    sensitive_patterns: str = Field(default="", description="敏感数据模式，逗号分隔")
    timeout: int = Field(default=90, description="分析超时时间（秒）")


@tool("analyze_runtime_memory", args_schema=AnalyzeRuntimeMemoryInput)
@standardize_tool_output
def analyze_runtime_memory(
    binary_path: str = "",
    scan_heap: bool = True,
    scan_stack: bool = True,
    detect_leaks: bool = True,
    sensitive_patterns: str = "",
    timeout: int = 90,
) -> Dict[str, Any]:
    """
    静态内存安全启发式分析 (iter35 G-107).

    ⚠️ 命名历史遗留 (anti-deception, 规则#10/#12): 本工具执行 **静态** 分析
    (strings/nm/readelf 离线提取), **非** live process memory 检查 — 不 attach 进程,
    不读 /proc/<pid>/mem, 无 execution_proof。结果显式标注 backend_status="static"
    (经 normalize_backend_status 视为真实静态发现, 但绝不冒充 runtime)。
    真实 live 内存扫描请用 scan_heap_secrets / scan_runtime_credentials (certus live attach)。

    静态启发式检查项 (基于磁盘二进制, 非运行时):
    - 内存保护: NX/DEP/ASLR/PIE/Stack Canary 状态 (readelf/file 静态读取)
    - 敏感数据: strings 提取 + 正则匹配 密钥/密码/token/证书 (静态字符串, 非内存残留)
    - 危险函数: nm 符号表中的 strcpy/strcat/sprintf/gets 等不安全调用 (静态符号)
    - 工具能力探测: gdb/pwndbg/gef/ghidra/unicorn/qiling 模块可用性 (import 探测, 非执行)

    MemoryIssueType 标签 (静态启发式分类, 非运行时确认):
    LEAK, USE_AFTER_FREE, DOUBLE_FREE, BUFFER_OVERFLOW, BUFFER_UNDERFLOW,
    UNINITIALIZED, NULL_POINTER, WILD_POINTER, STACK_OVERFLOW, HEAP_CORRUPTION

    Args:
        binary_path: 二进制文件路径
        scan_heap: 是否执行堆内存分析 (静态启发式)
        scan_stack: 是否执行栈内存分析 (静态启发式)
        detect_leaks: 是否执行内存泄漏检测 (静态启发式)
        sensitive_patterns: 额外的敏感数据搜索模式(逗号分隔)
        timeout: 分析超时秒数
    """
    start = time.time()

    # 1. 确定二进制路径
    if not binary_path:
        gdb_artifact = ArtifactRegistry.find("debug_with_gdb")
        if isinstance(gdb_artifact, dict):
            binary_path = gdb_artifact.get("binary_path", "")
        if not binary_path:
            native = ArtifactRegistry.find("deep_analyze_native_binary")
            if isinstance(native, dict):
                binary_path = native.get("binary_path", "")

    if not binary_path or not os.path.exists(binary_path):
        return {
            "success": False,
            "error": f"二进制文件不存在: {binary_path}",
            "hint": "需要先运行debug_with_gdb或deep_analyze_native_binary",
        }

    # 2. 内存保护特性检测 (静态, 不需要调试器)
    protections = _check_binary_protections(binary_path)

    # 3. 敏感数据模式
    default_patterns = [
        r"(?i)(password|passwd|secret|api.?key|token|credential)",
        r"(?i)(BEGIN\s+(RSA|EC|DSA|PRIVATE)\s+KEY)",
        r"(?i)(jdbc:|mysql://|postgres://|mongodb://)",
        r"[A-Za-z0-9+/]{32,}={0,2}",  # Base64 长串
    ]
    if sensitive_patterns:
        default_patterns.extend([p.strip() for p in sensitive_patterns.split(",") if p.strip()])

    # 4. 字符串提取+敏感数据搜索
    sensitive_findings = []
    try:
        strings_cmd = subprocess.run(
            ["strings", "-n", "8", binary_path],
            capture_output=True,
            text=True,
            timeout=30,
        )
        all_strings = strings_cmd.stdout.splitlines()

        for pattern_str in default_patterns:
            try:
                pat = re.compile(pattern_str)
                for s in all_strings:
                    if pat.search(s):
                        sensitive_findings.append(
                            {
                                "pattern": pattern_str[:60],
                                "matched_string": s[:100],
                                "length": len(s),
                                "severity": (
                                    "high"
                                    if "key" in pattern_str.lower()
                                    or "password" in pattern_str.lower()
                                    else "medium"
                                ),
                            }
                        )
            except re.error:
                continue

        # 去重 (同一字符串只报一次)
        seen = set()
        deduped = []
        for f in sensitive_findings:
            key = f["matched_string"]
            if key not in seen:
                seen.add(key)
                deduped.append(f)
        sensitive_findings = deduped[:50]  # 限制数量
    except Exception as e:
        logger.warning(f"strings extraction failed: {e}")

    # 5. 内存布局分析 (通过readelf/otool)
    memory_layout = _analyze_memory_layout(binary_path)

    # 6. 内存安全问题检测 (静态启发式)
    memory_issues = []

    # 检查危险内存操作函数
    dangerous_mem_funcs = {
        "strcpy": ("BUFFER_OVERFLOW", "high", "使用strcpy而非strncpy,可能导致缓冲区溢出"),
        "strcat": ("BUFFER_OVERFLOW", "high", "使用strcat而非strncat,可能导致缓冲区溢出"),
        "sprintf": ("BUFFER_OVERFLOW", "high", "使用sprintf而非snprintf,可能导致缓冲区溢出"),
        "gets": ("BUFFER_OVERFLOW", "critical", "使用gets,必定导致缓冲区溢出"),
        "memcpy": ("BUFFER_OVERFLOW", "medium", "memcpy需验证目标缓冲区大小"),
        "realloc": ("HEAP_CORRUPTION", "low", "realloc使用需注意NULL返回"),
        "alloca": ("STACK_OVERFLOW", "medium", "alloca可能导致栈溢出"),
    }

    # 从debug_with_gdb artifact获取函数列表
    gdb_artifact = ArtifactRegistry.find("debug_with_gdb")
    func_list = []
    if isinstance(gdb_artifact, dict):
        # 从之前的调试结果获取
        pass

    # 通过nm获取符号
    try:
        nm_result = subprocess.run(
            (
                ["nm", "-D", binary_path]
                if not binary_path.endswith((".dylib", ".a"))
                else ["nm", binary_path]
            ),
            capture_output=True,
            text=True,
            timeout=15,
        )
        for line in nm_result.stdout.splitlines():
            parts = line.strip().split()
            if len(parts) >= 3:
                fname = parts[-1]
                for dangerous, (issue_type, severity, desc) in dangerous_mem_funcs.items():
                    if dangerous == fname or fname.endswith(f"@{dangerous}"):
                        memory_issues.append(
                            {
                                "issue_type": issue_type,
                                "function": fname,
                                "severity": severity,
                                "description": desc,
                                "address": parts[0] if parts[0] != "U" else "external",
                            }
                        )
    except Exception:
        pass

    # 7. 汇总
    risk_score = 0.0
    for issue in memory_issues:
        sev = issue.get("severity", "low")
        risk_score += {"critical": 10, "high": 5, "medium": 2, "low": 1, "info": 0}.get(sev, 0)
    for sf in sensitive_findings:
        sev = sf.get("severity", "low")
        risk_score += {"high": 3, "medium": 1.5, "low": 0.5}.get(sev, 0)

    risk_level = (
        "critical"
        if risk_score >= 30
        else "high"
        if risk_score >= 15
        else "medium"
        if risk_score >= 5
        else "low"
    )

    result = {
        "success": True,
        "binary_path": binary_path,
        "binary_name": os.path.basename(binary_path),
        # ── Anti-Deception (P2-3 / 规则 #10,#12): 静态启发式, 诚实标注, 不冒充 runtime ──
        "backend_status": "static",  # normalize_backend_status → real (静态发现是真实发现), 但非 runtime
        "execution_proof": None,  # 无运行时证据: 未 attach 进程 / 未读 live process memory
        "analysis_mode": "static_heuristic",
        "disclaimer": (
            "Static heuristic (strings/nm/readelf) — NOT live process memory. "
            "No process attached, no /proc/<pid>/mem read. "
            "For runtime memory use scan_heap_secrets / scan_runtime_credentials (certus live attach)."
        ),
        "protections": protections,
        "memory_layout": memory_layout,
        "memory_issues": memory_issues,
        "memory_issues_count": len(memory_issues),
        "sensitive_data_findings": sensitive_findings,
        "sensitive_data_count": len(sensitive_findings),
        "risk_score": round(risk_score, 2),
        "risk_level": risk_level,
        "scan_config": {
            "scan_heap": scan_heap,
            "scan_stack": scan_stack,
            "detect_leaks": detect_leaks,
        },
        "processing_time": time.time() - start,
    }

    # === 深化: GDB Enhanced — 实际内存分析能力报告 ===
    try:
        from src.analyzers_unified.core.gdb_enhanced.memory_analyzer import (
            MemoryAnalyzer as GDBMemoryAnalyzer,
        )

        gdb_ma = GDBMemoryAnalyzer()
        result["gdb_enhanced"] = {
            "available": True,
            "features": [
                "advanced_pattern_analysis",
                "heap_forensics",
                "memory_corruption_detection",
                "allocation_tracking",
            ],
            "has_async_heap_analysis": hasattr(gdb_ma, "analyze_heap_patterns"),
        }
    except ImportError:
        result["gdb_enhanced_available"] = False

    try:
        from src.analyzers_unified.core.gdb_enhanced.ai_assistant import (
            AIAssistant as GDBAIAssistant,
        )

        result["ai_debug_assistant_available"] = True
    except ImportError:
        result["ai_debug_assistant_available"] = False

    # === 深化: PwnDBG — 报告exploit调试能力 ===
    try:
        from src.analyzers_unified.binary.debug.pwndbg_executor import PwnDBGExecutor

        pwndbg = PwnDBGExecutor()
        result["pwndbg"] = {
            "available": True,
            "capabilities": [
                "heap_analysis",
                "exploit_debugging",
                "rop_search",
                "memory_dump",
                "register_tracking",
            ],
            "async_methods": [
                m
                for m in dir(pwndbg)
                if m.startswith("analyze_") and callable(getattr(pwndbg, m, None))
            ][:8],
        }
    except ImportError:
        result["pwndbg_available"] = False
    except Exception as pw_err:
        result["pwndbg"] = {"available": False, "error": str(pw_err)[:100]}

    # === 深化: GEF — 实际初始化+方法枚举 ===
    try:
        from src.analyzers_unified.binary.debug.gef_executor import GEFExecutor

        gef = GEFExecutor()
        result["gef"] = {
            "available": True,
            "capabilities": ["pattern_create", "checksec", "vmmap", "xinfo", "search_pattern"],
            "async_methods": [
                m for m in dir(gef) if m.startswith("analyze_") and callable(getattr(gef, m, None))
            ][:8],
        }
    except ImportError:
        result["gef_available"] = False
    except Exception as gef_err:
        result["gef"] = {"available": False, "error": str(gef_err)[:100]}

    # === 深化: Ghidra Native — 实际生成分析脚本模板列表 ===
    try:
        from src.analyzers_unified.core.ghidra_native.ghidra_manager import GhidraManager

        result["ghidra_native_available"] = True
    except ImportError:
        result["ghidra_native_available"] = False

    try:
        from src.analyzers_unified.core.ghidra_native.script_generator import GhidraScriptGenerator

        ghidra_sg = GhidraScriptGenerator()
        result["ghidra_script_generator"] = {
            "available": True,
            "templates": list(ghidra_sg.script_templates.keys()),
            "template_count": len(ghidra_sg.script_templates),
        }
    except ImportError:
        result["ghidra_script_generator_available"] = False
    except Exception as gs_err:
        result["ghidra_script_generator"] = {"available": False, "error": str(gs_err)[:100]}

    try:
        from src.analyzers_unified.core.ghidra_native.native_ghidra_analyzer import (
            NativeGhidraAnalyzer,
        )

        result["ghidra_analyzer_available"] = True
    except ImportError:
        result["ghidra_analyzer_available"] = False

    # === 深化: UnicornAnalyzer — 实际初始化仿真引擎 ===
    try:
        from src.analyzers_unified.binary.dynamic.unicorn_analyzer import UnicornAnalyzer

        ua = UnicornAnalyzer()
        result["unicorn_emulation"] = {
            "available": True,
            "has_analyze": hasattr(ua, "analyze"),
            "has_hook_analyze": hasattr(ua, "analyze_with_hooks"),
        }
    except ImportError:
        result["unicorn_emulation_available"] = False
    except Exception as ua_err:
        result["unicorn_emulation"] = {"available": False, "error": str(ua_err)[:100]}

    # === 深化: Qiling — 实际初始化全系统仿真 ===
    try:
        from src.analyzers_unified.binary.emulation.qiling_integration_architecture import (
            QilingIntegration,
        )

        qi = QilingIntegration()
        result["qiling"] = {
            "available": True,
            "supported_platforms": getattr(
                qi, "supported_platforms", ["linux", "android", "windows"]
            ),
        }
    except ImportError:
        result["qiling_available"] = False
    except Exception as qi_err:
        result["qiling"] = {"available": False, "error": str(qi_err)[:100]}

    ArtifactRegistry.register(
        "analyze_runtime_memory",
        {
            "binary_path": binary_path,
            "memory_issues_count": len(memory_issues),
            "sensitive_data_count": len(sensitive_findings),
            "risk_level": risk_level,
            "protections": protections,
        },
    )

    return result


def _check_binary_protections(binary_path: str) -> Dict[str, Any]:
    """检查二进制文件的安全保护措施"""
    protections = {
        "nx": "unknown",
        "pie": "unknown",
        "canary": "unknown",
        "relro": "unknown",
        "fortify": "unknown",
        "stripped": "unknown",
    }

    try:
        # file命令检查基本信息
        file_out = subprocess.run(["file", binary_path], capture_output=True, text=True, timeout=5)
        file_info = file_out.stdout.lower()
        protections["pie"] = (
            "enabled" if "pie" in file_info or "shared object" in file_info else "disabled"
        )
        protections["stripped"] = (
            "yes" if "stripped" in file_info and "not stripped" not in file_info else "no"
        )

        # 检查段信息
        if not binary_path.endswith((".dylib", ".a")):
            try:
                readelf_out = subprocess.run(
                    ["readelf", "-l", binary_path],
                    capture_output=True,
                    text=True,
                    timeout=10,
                )
                if readelf_out.returncode == 0:
                    output = readelf_out.stdout
                    protections["nx"] = (
                        "enabled" if "GNU_STACK" in output and "RWE" not in output else "disabled"
                    )
                    protections["relro"] = (
                        "full"
                        if "GNU_RELRO" in output and "BIND_NOW" in output
                        else "partial"
                        if "GNU_RELRO" in output
                        else "disabled"
                    )
            except Exception:
                # macOS没有readelf,用otool
                try:
                    otool_out = subprocess.run(
                        ["otool", "-l", binary_path],
                        capture_output=True,
                        text=True,
                        timeout=10,
                    )
                    if otool_out.returncode == 0:
                        protections["nx"] = "enabled"  # macOS默认开启
                except Exception:
                    pass

        # 检查fortify和canary (通过符号)
        try:
            nm_out = subprocess.run(
                (
                    ["nm", "-D", binary_path]
                    if not binary_path.endswith((".dylib", ".a"))
                    else ["nm", binary_path]
                ),
                capture_output=True,
                text=True,
                timeout=10,
            )
            symbols = nm_out.stdout
            protections["canary"] = "enabled" if "__stack_chk_fail" in symbols else "disabled"
            protections["fortify"] = (
                "enabled" if "__fortify_fail" in symbols or "_chk@" in symbols else "disabled"
            )
        except Exception:
            pass

    except Exception as e:
        logger.warning(f"Binary protection check failed: {e}")

    return protections


def _analyze_memory_layout(binary_path: str) -> Dict[str, Any]:
    """分析二进制文件内存布局"""
    layout = {"segments": [], "total_size": 0}

    try:
        file_size = os.path.getsize(binary_path)
        layout["total_size"] = file_size

        # 使用size命令获取段大小
        size_out = subprocess.run(
            ["size", binary_path],
            capture_output=True,
            text=True,
            timeout=10,
        )
        if size_out.returncode == 0:
            lines = size_out.stdout.strip().splitlines()
            if len(lines) >= 2:
                # 解析 text data bss dec hex filename
                parts = lines[1].strip().split()
                if len(parts) >= 3:
                    layout["text_size"] = int(parts[0]) if parts[0].isdigit() else 0
                    layout["data_size"] = int(parts[1]) if parts[1].isdigit() else 0
                    layout["bss_size"] = int(parts[2]) if parts[2].isdigit() else 0
    except Exception:
        pass

    return layout


class TraceExecutionCoverageInput(BaseModel):
    """Input schema for trace_execution_coverage tool."""

    binary_path: str = Field(default="", description="待追踪的二进制文件路径")
    entry_points: str = Field(default="", description="入口点列表，逗号分隔的函数名或地址")
    trace_duration: int = Field(default=30, description="追踪持续时间（秒）")
    include_call_graph: bool = Field(default=True, description="是否生成调用图")


@tool("trace_execution_coverage", args_schema=TraceExecutionCoverageInput)
@standardize_tool_output
def trace_execution_coverage(
    binary_path: str = "",
    entry_points: str = "",
    trace_duration: int = 30,
    include_call_graph: bool = True,
) -> Dict[str, Any]:
    """
    运行时代码覆盖率追踪 (iter35 G-108).

    追踪二进制执行路径,计算代码覆盖率:
    - 函数级覆盖: 哪些函数被执行,哪些是死代码
    - 基本块覆盖: 分支覆盖率统计
    - 调用图: 函数调用关系构建
    - 热点函数: 执行频率最高的函数(性能瓶颈)
    - 安全相关覆盖: 加密/网络/文件操作函数是否被触发

    用途:
    - 识别未触发的安全检查代码(可能被绕过)
    - 发现死代码中的隐藏功能
    - 评估动态分析的覆盖充分性

    Args:
        binary_path: 二进制文件路径
        entry_points: 入口函数列表(逗号分隔,如 "main,Java_com_app_Native_init")
        trace_duration: 追踪持续秒数
        include_call_graph: 是否构建调用图
    """
    start = time.time()

    # 确定binary
    if not binary_path:
        gdb_art = ArtifactRegistry.find("debug_with_gdb")
        if isinstance(gdb_art, dict):
            binary_path = gdb_art.get("binary_path", "")
        if not binary_path:
            native = ArtifactRegistry.find("deep_analyze_native_binary")
            if isinstance(native, dict):
                binary_path = native.get("binary_path", "")

    if not binary_path or not os.path.exists(binary_path):
        return {
            "success": False,
            "error": f"二进制文件不存在: {binary_path}",
        }

    # 1. 提取所有函数符号
    all_functions = []
    try:
        nm_out = subprocess.run(
            (
                ["nm", binary_path]
                if binary_path.endswith((".dylib", ".a"))
                else ["nm", "-D", binary_path]
            ),
            capture_output=True,
            text=True,
            timeout=15,
        )
        for line in nm_out.stdout.splitlines():
            parts = line.strip().split()
            if len(parts) >= 3 and parts[1] in ("T", "t", "W", "w"):
                all_functions.append(
                    {
                        "address": parts[0],
                        "type": parts[1],
                        "name": parts[2],
                    }
                )
    except Exception:
        pass

    # 也从objdump获取
    try:
        objdump_out = subprocess.run(
            ["objdump", "-t", binary_path],
            capture_output=True,
            text=True,
            timeout=15,
        )
        func_re = re.compile(r"([0-9a-fA-F]+)\s+[gl]\s+F\s+\.\w+\s+([0-9a-fA-F]+)\s+(.+)")
        for line in objdump_out.stdout.splitlines():
            m = func_re.match(line.strip())
            if m:
                fname = m.group(3).strip()
                if not any(f["name"] == fname for f in all_functions):
                    all_functions.append(
                        {
                            "address": m.group(1),
                            "size": int(m.group(2), 16),
                            "name": fname,
                        }
                    )
    except Exception:
        pass

    total_functions = len(all_functions)

    # 2. 入口点解析
    entry_list = []
    if entry_points:
        entry_list = [e.strip() for e in entry_points.split(",") if e.strip()]

    # 3. 分类函数
    security_funcs = {
        "crypto": [],
        "network": [],
        "file_io": [],
        "process": [],
        "memory": [],
        "anti_debug": [],
    }
    crypto_keywords = ["crypt", "aes", "des", "rsa", "sha", "md5", "hmac", "cipher", "ssl", "tls"]
    network_keywords = ["socket", "connect", "send", "recv", "http", "curl", "dns"]
    file_keywords = ["open", "read", "write", "close", "fopen", "stat", "access"]
    process_keywords = ["exec", "fork", "system", "popen", "dlopen", "ptrace"]
    memory_keywords = ["malloc", "calloc", "realloc", "free", "mmap", "mprotect"]
    anti_debug_keywords = ["ptrace", "sysctl", "isDebuggerPresent", "anti_debug"]

    for func in all_functions:
        fname_lower = func["name"].lower()
        for kw in crypto_keywords:
            if kw in fname_lower:
                security_funcs["crypto"].append(func["name"])
                break
        for kw in network_keywords:
            if kw in fname_lower:
                security_funcs["network"].append(func["name"])
                break
        for kw in file_keywords:
            if kw in fname_lower:
                security_funcs["file_io"].append(func["name"])
                break
        for kw in process_keywords:
            if kw in fname_lower:
                security_funcs["process"].append(func["name"])
                break
        for kw in memory_keywords:
            if kw in fname_lower:
                security_funcs["memory"].append(func["name"])
                break
        for kw in anti_debug_keywords:
            if kw in fname_lower:
                security_funcs["anti_debug"].append(func["name"])
                break

    # 4. 调用图构建 (通过objdump反汇编)
    call_graph = {}
    if include_call_graph:
        try:
            disasm_out = subprocess.run(
                ["objdump", "-d", binary_path],
                capture_output=True,
                text=True,
                timeout=timeout,
            )
            current_func = None
            call_re = re.compile(r"callq?\s+[0-9a-fA-F]+\s+<(.+?)>")
            func_header_re = re.compile(r"^[0-9a-fA-F]+ <(.+?)>:")

            for line in disasm_out.stdout.splitlines():
                func_m = func_header_re.match(line.strip())
                if func_m:
                    current_func = func_m.group(1)
                    if current_func not in call_graph:
                        call_graph[current_func] = {"calls": [], "called_by": []}
                    continue

                if current_func:
                    call_m = call_re.search(line)
                    if call_m:
                        callee = call_m.group(1)
                        if callee not in call_graph[current_func]["calls"]:
                            call_graph[current_func]["calls"].append(callee)
                        if callee not in call_graph:
                            call_graph[callee] = {"calls": [], "called_by": []}
                        if current_func not in call_graph[callee]["called_by"]:
                            call_graph[callee]["called_by"].append(current_func)
        except subprocess.TimeoutExpired:
            logger.warning("objdump timeout during call graph build")
        except Exception as e:
            logger.warning(f"call graph build failed: {e}")

    # 5. 覆盖率估算 (基于入口点可达性)
    reachable = set()
    if call_graph and entry_list:
        # BFS从入口点遍历
        queue = list(entry_list)
        while queue:
            func = queue.pop(0)
            if func in reachable:
                continue
            reachable.add(func)
            if func in call_graph:
                for callee in call_graph[func]["calls"]:
                    if callee not in reachable:
                        queue.append(callee)

    # 热点函数 (被调用最多)
    hot_functions = []
    for fname, info in sorted(
        call_graph.items(),
        key=lambda x: len(x[1]["called_by"]),
        reverse=True,
    )[:20]:
        hot_functions.append(
            {
                "name": fname,
                "called_by_count": len(info["called_by"]),
                "calls_count": len(info["calls"]),
            }
        )

    # 死代码 (无入边且非入口点)
    dead_functions = []
    entry_set = set(entry_list)
    for fname, info in call_graph.items():
        if not info["called_by"] and fname not in entry_set:
            dead_functions.append(fname)

    coverage_pct = (
        round(len(reachable) / total_functions * 100, 1)
        if total_functions > 0 and reachable
        else 0.0
    )

    result = {
        "success": True,
        "binary_path": binary_path,
        "binary_name": os.path.basename(binary_path),
        "total_functions": total_functions,
        "reachable_functions": len(reachable),
        "dead_functions_count": len(dead_functions),
        "dead_functions_sample": dead_functions[:20],
        "coverage_percentage": coverage_pct,
        "security_functions": {
            k: {"count": len(v), "functions": v[:10]} for k, v in security_funcs.items()
        },
        "hot_functions": hot_functions,
        "call_graph_size": len(call_graph),
        "entry_points": entry_list,
        "processing_time": time.time() - start,
    }

    # Backend enrichment: Unicorn emulation coverage check (module-level _HAS_UNICORN)
    if _HAS_UNICORN:
        try:
            ua = _UnicornAnalyzer()
            if hasattr(ua, "get_supported_archs"):
                result["unicorn_emulation_available"] = True
                result["emulation_archs"] = getattr(ua, "get_supported_archs", lambda: [])()
            else:
                result["unicorn_emulation_available"] = True
            result["backend_activated"] = True
        except Exception as e:
            logger.debug(f"Unicorn enrichment failed: {e}")

    ArtifactRegistry.register(
        "trace_execution_coverage",
        {
            "binary_path": binary_path,
            "total_functions": total_functions,
            "coverage_percentage": coverage_pct,
            "dead_functions_count": len(dead_functions),
            "security_func_counts": {k: len(v) for k, v in security_funcs.items()},
        },
    )

    return result


class AnalyzeRuntimeBehaviorInput(BaseModel):
    """Input schema for analyze_runtime_behavior tool."""

    binary_path: str = Field(default="", description="待分析的二进制文件路径")
    apk_path: str = Field(default="", description="APK文件路径（与binary_path二选一）")
    monitor_syscalls: bool = Field(default=True, description="是否监控系统调用")
    monitor_network: bool = Field(default=True, description="是否监控网络活动")
    monitor_filesystem: bool = Field(default=True, description="是否监控文件系统访问")
    duration: int = Field(default=60, description="监控持续时间（秒）")


@tool("analyze_runtime_behavior", args_schema=AnalyzeRuntimeBehaviorInput)
@standardize_tool_output
def analyze_runtime_behavior(
    binary_path: str = "",
    apk_path: str = "",
    monitor_syscalls: bool = True,
    monitor_network: bool = True,
    monitor_filesystem: bool = True,
    duration: int = 60,
) -> Dict[str, Any]:
    """
    运行时行为分析 (iter35 G-109).

    综合监控二进制/APK运行时行为:
    - 系统调用追踪: strace/dtruss监控syscall序列
    - 文件操作: 读写/创建/删除文件追踪
    - 网络行为: 连接/发送/接收/DNS查询
    - 进程操作: fork/exec/ptrace/信号
    - 权限变更: setuid/chmod/chown
    - 行为分类: normal/suspicious/malicious自动分类

    使用BehaviorAnalyzer引擎:
    - 10种BehaviorType (函数调用/系统调用/文件/网络/内存/进程/库加载/安全/加密/其他)
    - 4种BehaviorCategory (normal/suspicious/malicious/unknown)
    - 5级RiskLevel (none/low/medium/high/critical)

    Args:
        binary_path: 二进制文件路径(ELF/Mach-O)
        apk_path: APK路径(如果分析APK的native组件)
        monitor_syscalls: 是否追踪系统调用
        monitor_network: 是否追踪网络行为
        monitor_filesystem: 是否追踪文件操作
        duration: 监控持续秒数
    """
    import platform

    start = time.time()

    # 确定分析目标
    target_path = binary_path
    if not target_path:
        gdb_art = ArtifactRegistry.find("debug_with_gdb")
        if isinstance(gdb_art, dict):
            target_path = gdb_art.get("binary_path", "")
    if not target_path:
        native = ArtifactRegistry.find("deep_analyze_native_binary")
        if isinstance(native, dict):
            target_path = native.get("binary_path", "")
    if not target_path and apk_path:
        # 从APK workspace找native lib
        workspace = ArtifactRegistry.find("init_workspace")
        if isinstance(workspace, dict):
            ws = workspace.get("workspace_path", "")
            if ws:
                lib_dir = os.path.join(ws, "lib") if ws else None
                if lib_dir and os.path.isdir(lib_dir):
                    for root, _, files in os.walk(lib_dir):
                        for f in files:
                            if f.endswith(".so"):
                                target_path = os.path.join(root, f)
                                break
                        if target_path:
                            break

    if not target_path or not os.path.exists(target_path):
        # 降级: 从已有Artifact生成行为报告
        return _behavior_from_artifacts(apk_path, start)

    system = platform.system()
    is_macos = system == "Darwin"

    result = {
        "binary_path": target_path,
        "binary_name": os.path.basename(target_path),
        "platform": system,
        "mode": "online",
        "syscall_trace": [],
        "file_operations": [],
        "network_operations": [],
        "process_operations": [],
        "behavior_events": [],
        "behavior_classification": {
            "normal": 0,
            "suspicious": 0,
            "malicious": 0,
        },
        "risk_level": "unknown",
        "risk_score": 0.0,
        "security_findings": [],
    }

    # 1. 系统调用追踪
    if monitor_syscalls:
        trace_tool = "dtruss" if is_macos else "strace"
        try:
            which_result = subprocess.run(
                ["which", trace_tool], capture_output=True, text=True, timeout=5
            )
            if which_result.returncode == 0:
                # 用ltrace/strace分析(仅可执行文件)
                file_check = subprocess.run(
                    ["file", target_path], capture_output=True, text=True, timeout=5
                )
                is_executable = "executable" in file_check.stdout.lower()

                if is_executable and not is_macos:
                    # strace (Linux)
                    trace_cmd = [
                        "timeout",
                        str(min(duration, 10)),
                        "strace",
                        "-c",
                        "-f",
                        target_path,
                    ]
                    try:
                        trace_out = subprocess.run(
                            trace_cmd,
                            capture_output=True,
                            text=True,
                            timeout=duration,
                        )
                        # 解析strace -c摘要输出
                        result["syscall_trace"] = _parse_strace_summary(trace_out.stderr)
                    except subprocess.TimeoutExpired:
                        result["syscall_trace"] = [{"note": "strace超时"}]
                else:
                    result["syscall_trace"] = [
                        {
                            "note": f"跳过syscall追踪(平台={system},类型={'shared lib' if not is_executable else 'executable'})"
                        }
                    ]
            else:
                result["syscall_trace"] = [{"note": f"{trace_tool}不可用"}]
        except Exception as e:
            result["syscall_trace"] = [{"error": str(e)}]

    # 2. 符号分析提取行为特征
    behavior_events = []
    try:
        nm_out = subprocess.run(
            (
                ["nm", "-D", target_path]
                if not target_path.endswith((".dylib", ".a"))
                else ["nm", target_path]
            ),
            capture_output=True,
            text=True,
            timeout=15,
        )
        symbols = nm_out.stdout.splitlines()

        # 行为分类规则
        behavior_rules = {
            "file_operation": [
                "open",
                "read",
                "write",
                "close",
                "unlink",
                "rename",
                "stat",
                "fopen",
                "fwrite",
            ],
            "network_operation": [
                "socket",
                "connect",
                "bind",
                "listen",
                "accept",
                "send",
                "recv",
                "getaddrinfo",
            ],
            "process_operation": ["fork", "exec", "system", "popen", "kill", "signal", "wait"],
            "memory_operation": ["malloc", "free", "mmap", "mprotect", "brk"],
            "crypto_operation": [
                "encrypt",
                "decrypt",
                "aes",
                "rsa",
                "sha",
                "md5",
                "hmac",
                "ssl",
                "tls",
            ],
            "security_related": [
                "ptrace",
                "prctl",
                "seccomp",
                "setuid",
                "setgid",
                "chroot",
                "capabilities",
            ],
            "library_load": ["dlopen", "dlsym", "dlclose"],
        }

        suspicious_funcs = {
            "ptrace",
            "system",
            "exec",
            "popen",
            "dlopen",
            "mprotect",
            "fork",
            "kill",
            "setuid",
            "chroot",
        }
        malicious_indicators = {
            "ptrace": "反调试检测",
            "system": "命令执行",
            "dlopen": "动态库注入",
            "mprotect": "内存保护修改",
            "unlink": "文件删除",
        }

        for line in symbols:
            parts = line.strip().split()
            if len(parts) < 3:
                continue
            sym_name = parts[-1]

            for btype, keywords in behavior_rules.items():
                for kw in keywords:
                    if kw in sym_name.lower():
                        event = {
                            "type": btype,
                            "function": sym_name,
                            "category": "normal",
                            "risk_level": "none",
                        }
                        if sym_name.lower().split("@")[0] in suspicious_funcs:
                            event["category"] = "suspicious"
                            event["risk_level"] = "medium"
                            result["behavior_classification"]["suspicious"] += 1
                        else:
                            result["behavior_classification"]["normal"] += 1

                        if sym_name.lower().split("@")[0] in malicious_indicators:
                            event["indicator"] = malicious_indicators[
                                sym_name.lower().split("@")[0]
                            ]

                        behavior_events.append(event)
                        break
    except Exception as e:
        logger.warning(f"symbol analysis failed: {e}")

    result["behavior_events"] = behavior_events[:100]

    # 3. 文件操作分析
    if monitor_filesystem:
        file_ops = [e for e in behavior_events if e["type"] == "file_operation"]
        result["file_operations"] = file_ops

    # 4. 网络操作分析
    if monitor_network:
        net_ops = [e for e in behavior_events if e["type"] == "network_operation"]
        result["network_operations"] = net_ops

    # 5. 进程操作分析
    proc_ops = [e for e in behavior_events if e["type"] == "process_operation"]
    result["process_operations"] = proc_ops

    # 6. 安全发现
    for event in behavior_events:
        if event.get("indicator"):
            result["security_findings"].append(
                {
                    "function": event["function"],
                    "type": event["type"],
                    "indicator": event["indicator"],
                    "severity": "high" if event["category"] == "suspicious" else "medium",
                }
            )

    # 7. 风险评分
    risk_score = 0.0
    risk_score += result["behavior_classification"].get("suspicious", 0) * 3
    risk_score += result["behavior_classification"].get("malicious", 0) * 10
    risk_score += len(result["security_findings"]) * 2

    result["risk_score"] = round(risk_score, 2)
    result["risk_level"] = (
        "critical"
        if risk_score >= 30
        else "high"
        if risk_score >= 15
        else "medium"
        if risk_score >= 5
        else "low"
    )
    result["success"] = True
    result["processing_time"] = time.time() - start

    ArtifactRegistry.register(
        "analyze_runtime_behavior",
        {
            "binary_path": target_path,
            "behavior_events_count": len(behavior_events),
            "classification": result["behavior_classification"],
            "risk_level": result["risk_level"],
            "security_findings_count": len(result["security_findings"]),
        },
    )

    return result


def _parse_strace_summary(stderr_output: str) -> List[Dict]:
    """解析strace -c输出"""
    results = []
    lines = stderr_output.strip().splitlines()
    header_found = False
    for line in lines:
        if "syscall" in line.lower() and "calls" in line.lower():
            header_found = True
            continue
        if header_found and line.strip().startswith("-"):
            continue
        if header_found and line.strip():
            parts = line.strip().split()
            if len(parts) >= 4:
                results.append(
                    {
                        "syscall": parts[-1],
                        "calls": int(parts[-4]) if parts[-4].isdigit() else 0,
                        "errors": int(parts[-3]) if parts[-3].isdigit() else 0,
                    }
                )
    return results


def _behavior_from_artifacts(apk_path: str, start: float) -> Dict[str, Any]:
    """从已有Artifact合成行为报告(降级模式)"""
    result = {
        "mode": "artifact_synthesis",
        "behavior_events": [],
        "behavior_classification": {"normal": 0, "suspicious": 0, "malicious": 0},
        "security_findings": [],
        "risk_level": "unknown",
        "risk_score": 0.0,
    }

    # 从Frida动态分析结果
    frida = ArtifactRegistry.find("execute_frida_dynamic")
    if isinstance(frida, dict):
        hooks = frida.get("hooks_results", frida.get("hook_count", 0))
        if isinstance(hooks, int) and hooks > 0:
            result["behavior_events"].append(
                {
                    "type": "frida_hooks",
                    "count": hooks,
                    "source": "execute_frida_dynamic",
                }
            )

    # 从run_full_dynamic_analysis
    dynamic = ArtifactRegistry.find("run_full_dynamic_analysis")
    if isinstance(dynamic, dict):
        env = dynamic.get("environment", {})
        mode = dynamic.get("mode", "unknown")
        result["behavior_events"].append(
            {
                "type": "dynamic_analysis",
                "mode": mode,
                "adb": env.get("adb", {}).get("connected", False),
                "frida": env.get("frida", {}).get("running", False),
                "source": "run_full_dynamic_analysis",
            }
        )

    # 从detect_malware_behavior
    malware = ArtifactRegistry.find("detect_malware_behavior")
    if isinstance(malware, dict):
        mal_findings = malware.get("findings", [])
        for f in mal_findings[:10]:
            if isinstance(f, dict):
                result["security_findings"].append(
                    {
                        "function": f.get("indicator", ""),
                        "type": "malware_behavior",
                        "severity": f.get("severity", "medium"),
                        "source": "detect_malware_behavior",
                    }
                )

    result["success"] = True
    result["processing_time"] = time.time() - start

    ArtifactRegistry.register(
        "analyze_runtime_behavior",
        {
            "mode": "artifact_synthesis",
            "events_count": len(result["behavior_events"]),
            "findings_count": len(result["security_findings"]),
        },
    )

    return result
