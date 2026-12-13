#!/usr/bin/env python3

"""
Ghidra 集成模块

此模块提供了与 Ghidra 反编译和分析工具的集成，用于深度分析各种二进制格式文件。
支持对 ELF、PE、Mach-O 等多种二进制格式的反编译和分析。
"""

import json
import logging
import os
import shutil
import subprocess
import sys
import tempfile
import time
from typing import Any, Dict, List, Optional, Tuple


# 配置日志
logger = logging.getLogger("binary_analysis.ghidra")

# Ghidra相关路径配置
GHIDRA_HEADLESS = os.getenv(
    "GHIDRA_HEADLESS",
    "/opt/homebrew/Caskroom/ghidra/11.3.1-20250219/ghidra_11.3.1_PUBLIC/support/analyzeHeadless",
)
GHIDRA_PROJECT_DIR = os.getenv("GHIDRA_PROJECT_DIR", "/tmp/ghidra_projects")
# 调整为新的目录结构
GHIDRA_SCRIPTS_DIR = os.getenv(
    "GHIDRA_SCRIPTS_DIR",
    os.path.join(
        os.path.dirname(os.path.dirname(os.path.dirname(__file__))), "core/engines/ghidra/scripts"
    ),
)

# 确保目录存在
os.makedirs(GHIDRA_PROJECT_DIR, exist_ok=True)


class GhidraAnalyzer:
    """Ghidra 分析器，提供反编译和高级代码分析功能"""

    def __init__(self) -> None:
        """初始化 Ghidra 分析器"""
        self.available = self._check_ghidra()

    def _check_ghidra(self) -> bool:
        """检查 Ghidra 是否可用"""
        if not os.path.exists(GHIDRA_HEADLESS):
            logger.warning(f"Ghidra Headless 未找到: {GHIDRA_HEADLESS}")
            return False

        return True

    def analyze(self, file_path: str, options: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
        """
        使用 Ghidra 分析二进制文件

        Args:
            file_path: 二进制文件路径
            options: 分析选项

        Returns:
            分析结果字典
        """
        if not self.available:
            return {"error": "Ghidra 不可用"}

        if not os.path.exists(file_path):
            return {"error": "文件不存在"}

        # 分析结果
        result = {
            "functions": [],
            "strings": [],
            "function_calls": [],
            "decompiled_code": {},
            "summary": {},
        }

        try:
            # 创建临时项目目录
            project_name = f"ghidra_project_{int(time.time())}"
            project_path = os.path.join(GHIDRA_PROJECT_DIR, project_name)

            # 确保目录存在
            os.makedirs(project_path, exist_ok=True)

            # 准备输出目录
            output_dir = os.path.join(project_path, "output")
            os.makedirs(output_dir, exist_ok=True)

            # 分析二进制文件
            self._run_ghidra_analysis(file_path, project_path, project_name, output_dir, options)

            # 解析分析结果
            self._parse_analysis_results(result, output_dir)

            # 清理临时项目目录（可选，根据需要决定是否保留）
            if options and not options.get("keep_temp_files", False):
                shutil.rmtree(project_path, ignore_errors=True)

        except Exception as e:
            logger.error(f"Ghidra 分析错误: {e!s}")
            result["error"] = str(e)

        return result

    def _run_ghidra_analysis(
        self,
        file_path: str,
        project_dir: str,
        project_name: str,
        output_dir: str,
        options: Optional[Dict[str, Any]] = None,
    ) -> bool:
        """
        运行 Ghidra 分析并执行脚本

        Args:
            file_path: 文件路径
            project_dir: 项目目录
            project_name: 项目名称
            output_dir: 输出目录
            options: 分析选项

        Returns:
            是否成功执行分析
        """
        try:
            # 获取分析超时时间
            timeout = 300
            if options and "timeout" in options:
                timeout = options["timeout"]

            # 检查脚本路径是否存在
            script_path = os.path.join(GHIDRA_SCRIPTS_DIR, "ExtractAnalysisData.java")
            if not os.path.exists(script_path):
                # 如果脚本不存在，创建一个基本的分析脚本
                logger.warning(f"分析脚本不存在，创建基本脚本: {script_path}")
                os.makedirs(GHIDRA_SCRIPTS_DIR, exist_ok=True)
                self._create_analysis_script(script_path)

            # 准备 Ghidra 分析命令
            cmd = [
                GHIDRA_HEADLESS,
                project_dir,
                project_name,
                "-import",
                file_path,
                "-overwrite",
                "-scriptPath",
                GHIDRA_SCRIPTS_DIR,
                "-analysisTimeoutPerFile",
                str(timeout),
                "-max-cpu",
                "0",  # 使用所有可用CPU核心
                "-log",
                os.path.join(output_dir, "ghidra_analysis.log"),
            ]

            # 只有在脚本存在的情况下才添加脚本参数
            if os.path.exists(script_path):
                cmd.extend(["-postScript", "ExtractAnalysisData.java", output_dir])

            # 添加其他分析选项
            # 注意：在某些版本的Ghidra中，-analyzeAll参数可能不受支持，这里移除该选项
            # if options and options.get("analyze_all", False):
            #     cmd.append("-analyzeAll")
            if options and options.get("no_analysis", False):
                cmd.append("-noanalysis")

            # 执行 Ghidra 分析
            logger.info(f"执行 Ghidra 分析: {' '.join(cmd)}")
            process = subprocess.Popen(
                cmd,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                universal_newlines=True,
                start_new_session=(os.name == "posix"),
            )

            # 设置超时（默认最多等待20分钟）
            process_timeout = 1200
            if options and "process_timeout" in options:
                process_timeout = options["process_timeout"]

            stdout, stderr = process.communicate(timeout=process_timeout)

            # 检查执行结果
            if process.returncode != 0:
                logger.error(f"Ghidra 分析失败: {stderr}")
                return False

            logger.info("Ghidra 分析完成")
            return True

        except subprocess.TimeoutExpired:
            import signal

            logger.error(f"Ghidra 分析超时（{process_timeout}秒）")
            if os.name == "posix" and process.pid > 1 and process.pid != os.getpgrp():
                try:
                    os.killpg(process.pid, signal.SIGKILL)
                except (ProcessLookupError, PermissionError):
                    pass
            try:
                process.kill()
                process.communicate(timeout=5)
            except Exception:
                if process.stdout:
                    process.stdout.close()
                if process.stderr:
                    process.stderr.close()
                try:
                    process.wait(timeout=1)
                except Exception:
                    pass
            return False
        except Exception as e:
            logger.error(f"执行 Ghidra 分析出错: {e!s}")
            return False

    def _create_analysis_script(self, script_path: str) -> None:
        """
        创建基本的Ghidra分析脚本

        Args:
            script_path: 脚本保存路径
        """
        script_content = """//ExtractAnalysisData.java - 提取二进制文件基本信息的Ghidra脚本
//@category Rever-APK
//@author Rever-APK Team

import java.io.File;
import java.io.FileWriter;
import java.util.ArrayList;
import java.util.List;

import ghidra.app.script.GhidraScript;
import ghidra.program.model.listing.*;
import ghidra.program.model.symbol.*;
import ghidra.program.model.address.*;

public class ExtractAnalysisData extends GhidraScript {

    @Override
    public void run() throws Exception {
        println("开始分析程序...");

        // 获取输出目录
        String outputDir = ".";
        if (getScriptArgs().length > 0) {
            outputDir = getScriptArgs()[0];
        }

        // 创建输出目录
        File outputPath = new File(outputDir);
        if (!outputPath.exists()) {
            outputPath.mkdirs();
        }

        Program program = currentProgram;
        String programName = program.getName();

        // 输出基本程序信息
        StringBuilder summary = new StringBuilder();
        summary.append("程序名称: ").append(programName).append("\\n");
        summary.append("文件类型: ").append(program.getExecutableFormat()).append("\\n");
        summary.append("处理器: ").append(program.getLanguage().getProcessor().toString()).append("\\n");

        // 提取函数数量
        FunctionManager functionManager = program.getFunctionManager();
        FunctionIterator functions = functionManager.getFunctions(true);
        int functionCount = 0;
        for (Function function : functions) {
            functionCount++;
        }
        summary.append("函数数量: ").append(functionCount).append("\\n");

        // 保存摘要信息
        try (FileWriter writer = new FileWriter(new File(outputPath, "summary.txt"))) {
            writer.write(summary.toString());
        }

        println("分析完成，结果保存至: " + outputPath.getAbsolutePath());
    }
}
"""

        # 确保目录存在
        os.makedirs(os.path.dirname(script_path), exist_ok=True)

        # 写入脚本
        with open(script_path, "w", encoding="utf-8") as f:
            f.write(script_content)

        logger.info(f"创建基本分析脚本: {script_path}")

    def _parse_analysis_results(self, result: Dict[str, Any], output_dir: str) -> None:
        """
        解析 Ghidra 分析结果

        Args:
            result: 结果字典，将被修改
            output_dir: 输出目录
        """
        # 读取函数信息
        functions_file = os.path.join(output_dir, "functions.json")
        if os.path.exists(functions_file):
            try:
                with open(functions_file, encoding="utf-8") as f:
                    functions_data = json.load(f)
                    result["functions"] = functions_data
            except Exception as e:
                logger.error(f"解析函数信息出错: {e!s}")

        # 读取字符串信息
        strings_file = os.path.join(output_dir, "strings.json")
        if os.path.exists(strings_file):
            try:
                with open(strings_file, encoding="utf-8") as f:
                    strings_data = json.load(f)
                    result["strings"] = strings_data
            except Exception as e:
                logger.error(f"解析字符串信息出错: {e!s}")

        # 读取函数调用信息
        calls_file = os.path.join(output_dir, "function_calls.json")
        if os.path.exists(calls_file):
            try:
                with open(calls_file, encoding="utf-8") as f:
                    calls_data = json.load(f)
                    result["function_calls"] = calls_data
            except Exception as e:
                logger.error(f"解析函数调用信息出错: {e!s}")

        # 读取摘要信息
        summary_file = os.path.join(output_dir, "summary.json")
        summary_txt = os.path.join(output_dir, "summary.txt")

        if os.path.exists(summary_file):
            try:
                with open(summary_file, encoding="utf-8") as f:
                    summary_data = json.load(f)
                    result["summary"] = summary_data
            except Exception as e:
                logger.error(f"解析JSON摘要信息出错: {e!s}")
        elif os.path.exists(summary_txt):
            try:
                with open(summary_txt, encoding="utf-8") as f:
                    summary_text = f.read()
                    # 解析文本格式摘要
                    summary_data = {}
                    for line in summary_text.splitlines():
                        if ":" in line:
                            key, value = line.split(":", 1)
                            summary_data[key.strip()] = value.strip()
                    result["summary"] = summary_data
            except Exception as e:
                logger.error(f"解析文本摘要信息出错: {e!s}")

        # 读取反编译代码（针对重要函数）
        decompiled_dir = os.path.join(output_dir, "decompiled")
        if os.path.exists(decompiled_dir):
            decompiled_code = {}
            for file_name in os.listdir(decompiled_dir):
                if file_name.endswith(".c"):
                    try:
                        function_addr = file_name.replace(".c", "")
                        with open(os.path.join(decompiled_dir, file_name)) as f:
                            decompiled_code[function_addr] = f.read()
                    except Exception as e:
                        logger.error(f"读取反编译代码出错 ({file_name}): {e!s}")

            result["decompiled_code"] = decompiled_code

    def decompile_function(
        self, file_path: str, function_address: str, options: Optional[Dict[str, Any]] = None
    ) -> str:
        """
        反编译特定函数

        Args:
            file_path: 二进制文件路径
            function_address: 函数地址
            options: 反编译选项

        Returns:
            反编译后的代码
        """
        if not self.available:
            return "Ghidra 不可用"

        if not os.path.exists(file_path):
            return "文件不存在"

        try:
            # 创建临时项目和输出目录
            with tempfile.TemporaryDirectory() as temp_dir:
                project_name = f"ghidra_func_{int(time.time())}"
                project_path = os.path.join(temp_dir, "project")
                output_dir = os.path.join(temp_dir, "output")

                os.makedirs(project_path, exist_ok=True)
                os.makedirs(output_dir, exist_ok=True)

                # 运行 Ghidra 分析
                cmd = [
                    GHIDRA_HEADLESS,
                    project_path,
                    project_name,
                    "-import",
                    file_path,
                    "-overwrite",
                    "-scriptPath",
                    GHIDRA_SCRIPTS_DIR,
                    "-postScript",
                    "DecompileFunction.java",
                    function_address,
                    output_dir,
                    "-max-cpu",
                    "0",
                ]

                process = subprocess.Popen(
                    cmd,
                    stdout=subprocess.PIPE,
                    stderr=subprocess.PIPE,
                    universal_newlines=True,
                    start_new_session=(os.name == "posix"),
                )

                try:
                    stdout, stderr = process.communicate(timeout=300)
                except subprocess.TimeoutExpired:
                    import signal

                    if os.name == "posix" and process.pid > 1 and process.pid != os.getpgrp():
                        try:
                            os.killpg(process.pid, signal.SIGKILL)
                        except (ProcessLookupError, PermissionError):
                            pass
                    try:
                        process.kill()
                        process.communicate(timeout=5)
                    except Exception:
                        if process.stdout:
                            process.stdout.close()
                        if process.stderr:
                            process.stderr.close()
                        try:
                            process.wait(timeout=1)
                        except Exception:
                            pass
                    raise

                # 读取反编译结果
                decompiled_file = os.path.join(output_dir, f"{function_address}.c")
                if os.path.exists(decompiled_file):
                    with open(decompiled_file, encoding="utf-8") as f:
                        return f.read()
                else:
                    return f"反编译失败: 无法找到输出文件。错误信息: {stderr}"

        except Exception as e:
            return f"反编译函数出错: {e!s}"


# Ghidra 分析插件，提供各种特定分析功能
class GhidraPlugin:
    """
    Ghidra 插件基类，所有特定分析插件都应该继承此类
    """

    def __init__(self) -> None:
        """初始化插件"""
        self.ghidra = GhidraAnalyzer()

    def analyze(self, file_path: str, options: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
        """
        执行分析

        Args:
            file_path: 文件路径
            options: 分析选项

        Returns:
            分析结果
        """
        raise NotImplementedError("子类必须实现 analyze 方法")


# 安全分析插件
class SecurityAnalysisPlugin(GhidraPlugin):
    """使用 Ghidra 执行安全相关分析"""

    def analyze(self, file_path: str, options: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
        """
        执行安全分析

        Args:
            file_path: 文件路径
            options: 分析选项

        Returns:
            安全分析结果
        """
        # 配置分析选项
        analysis_options = {
            "timeout": 600,  # 更长的超时时间
            "keep_temp_files": True,  # 保留临时文件以便调试
            # "analyze_all": True,  # 执行完整分析（不再使用此选项）
        }

        # 合并用户提供的选项
        if options:
            analysis_options.update(options)

        # 执行 Ghidra 分析
        result = self.ghidra.analyze(file_path, analysis_options)

        # 提取安全相关发现
        security_findings = []

        # 分析危险函数调用
        dangerous_functions = [
            "system",
            "exec",
            "popen",
            "fork",
            "memcpy",
            "strcpy",
            "gets",
            "scanf",
            "sprintf",
            "vsprintf",
            "CreateProcess",
            "WinExec",
            "ShellExecute",
            "LoadLibrary",
            "srand",
            "rand",
        ]

        # 检查函数调用
        for call in result.get("function_calls", []):
            if "target_name" in call and any(
                df in call["target_name"] for df in dangerous_functions
            ):
                security_findings.append(
                    {
                        "type": "dangerous_function_call",
                        "function": call["target_name"],
                        "caller": call.get("caller_name", "unknown"),
                        "address": call.get("address", "0x0"),
                        "severity": (
                            "high"
                            if any(f in call["target_name"] for f in ["system", "exec", "popen"])
                            else "medium"
                        ),
                    }
                )

        # 检查字符串中的敏感信息
        sensitive_patterns = [
            "password",
            "secret",
            "api_key",
            "token",
            "credential",
            "admin",
            "root",
            "private",
            "/dev/",
            "/proc/",
        ]

        for string in result.get("strings", []):
            if "value" in string and any(
                pattern in string["value"].lower() for pattern in sensitive_patterns
            ):
                security_findings.append(
                    {
                        "type": "sensitive_string",
                        "value": string["value"],
                        "address": string.get("address", "0x0"),
                        "severity": "medium",
                    }
                )

        # 返回安全分析结果
        security_result = {
            "findings": security_findings,
            "binary_info": result.get("summary", {}),
            "total_dangerous_functions": len(
                [f for f in security_findings if f["type"] == "dangerous_function_call"]
            ),
            "total_sensitive_strings": len(
                [f for f in security_findings if f["type"] == "sensitive_string"]
            ),
        }

        return security_result


# Mach-O 分析插件，专门用于分析 macOS/iOS 二进制文件
class MachOAnalysisPlugin(GhidraPlugin):
    """使用 Ghidra 执行 Mach-O 特定分析"""

    def analyze(self, file_path: str, options: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
        """
        执行 Mach-O 分析

        Args:
            file_path: Mach-O 文件路径
            options: 分析选项

        Returns:
            Mach-O 分析结果
        """
        # 验证是否为 Mach-O 文件
        if not self._is_macho(file_path):
            return {"error": "不是有效的 Mach-O 文件"}

        # 执行基本分析
        result = self.ghidra.analyze(file_path, options)

        # 提取 Mach-O 特定信息
        macho_info = {
            "load_commands": [],
            "segments": [],
            "objective_c_info": {"classes": [], "methods": [], "ivars": []},
        }

        # 这里将使用 Ghidra 的分析结果提取 Mach-O 特定信息
        # 实际项目中应该使用特定的 Ghidra 脚本来提取这些信息

        # 合并结果
        result["macho_info"] = macho_info

        return result

    def _is_macho(self, file_path: str) -> bool:
        """检查文件是否为 Mach-O 格式"""
        try:
            with open(file_path, "rb") as f:
                magic = f.read(4)
                return magic in [
                    b"\xce\xfa\xed\xfe",  # MH_MAGIC
                    b"\xcf\xfa\xed\xfe",  # MH_MAGIC_64
                    b"\xca\xfe\xba\xbe",  # FAT_MAGIC
                    b"\xbe\xba\xfe\xca",  # FAT_CIGAM
                ]
        except Exception:
            return False


# ARM 特定分析插件
class ARMAnalysisPlugin(GhidraPlugin):
    """使用 Ghidra 执行 ARM 架构特定分析"""

    def analyze(self, file_path: str, options: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
        """
        执行 ARM 分析

        Args:
            file_path: 文件路径
            options: 分析选项

        Returns:
            ARM 分析结果
        """
        # 执行基本分析
        result = self.ghidra.analyze(file_path, options)

        # 检查是否为 ARM 架构
        if "summary" in result and result["summary"].get("arch", "").lower() not in [
            "arm",
            "arm64",
            "aarch64",
        ]:
            return {"error": "不是 ARM 架构二进制文件"}

        # 提取 ARM 特定信息
        arm_info = {
            "thumb_mode_functions": [],
            "interworking_functions": [],
            "privileged_instructions": [],
        }

        # 从函数中提取 ARM 特定特征
        for function in result.get("functions", []):
            # 检查是否为 Thumb 模式
            if function.get("is_thumb", False):
                arm_info["thumb_mode_functions"].append(
                    {
                        "name": function.get("name", "unknown"),
                        "address": function.get("address", "0x0"),
                    }
                )

            # 检查是否为交错函数（同时包含 ARM 和 Thumb 代码）
            if function.get("is_interworking", False):
                arm_info["interworking_functions"].append(
                    {
                        "name": function.get("name", "unknown"),
                        "address": function.get("address", "0x0"),
                    }
                )

        # 扫描代码中的特权指令
        for instr in result.get("instructions", []):
            if instr.get("mnemonic") in ["svc", "msr", "mrs", "cps", "wfi", "smc"]:
                arm_info["privileged_instructions"].append(
                    {
                        "instruction": f"{instr.get('mnemonic')} {instr.get('operands', '')}",
                        "address": instr.get("address", "0x0"),
                        "function": instr.get("function_name", "unknown"),
                    }
                )

        # 合并结果
        result["arm_info"] = arm_info

        return result
