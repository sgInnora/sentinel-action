"""
基础设施层: ILSpy 命令行适配器

通过 subprocess 调用 ilspycmd (ILSpy CLI) 实现 .NET 反编译。
支持完整程序集反编译、类型列表、字符串提取等功能。

依赖:
- ilspycmd: ILSpy 命令行版本 (https://github.com/icsharpcode/ILSpy)
- 预期路径: vendor/ilspy/ilspycmd 或 系统 PATH

作者: Antigravity (Innora.ai CTO)
创建: 2026-02-06
"""

import json
import os
import re
import shutil
import subprocess
from pathlib import Path
from typing import List, Optional

from src.ports.binary.decompiler import (
    DecompilationError,
    DecompilationFormat,
    DecompilationResult,
    DecompiledType,
    DecompilerNotAvailableError,
    DotNetDecompilerPort,
)


class ILSpyAdapter(DotNetDecompilerPort):
    """
    ILSpy 命令行适配器

    封装 ilspycmd 调用，将反编译结果流式传回 Python。
    支持 Linux x64 self-contained 版本，无需安装 .NET Runtime。
    """

    # 敏感字符串正则模式（API Key、URL、加密密钥等）
    SENSITIVE_PATTERNS = [
        re.compile(r'https?://[^\s"\']+', re.IGNORECASE),  # URL
        re.compile(r"[A-Za-z0-9+/]{40,}={0,2}"),  # Base64 长字符串
        re.compile(r"[a-f0-9]{32,}", re.IGNORECASE),  # Hex 字符串 (MD5/SHA)
        re.compile(r"sk-[a-zA-Z0-9]{24,}"),  # OpenAI API Key
        re.compile(r"AKIA[A-Z0-9]{16}"),  # AWS Access Key
        re.compile(r"ghp_[a-zA-Z0-9]{36}"),  # GitHub Token
        re.compile(r"eyJ[a-zA-Z0-9_-]*\.eyJ[a-zA-Z0-9_-]*"),  # JWT Token
        re.compile(r'password\s*[:=]\s*["\']?[^"\';\s]+', re.IGNORECASE),  # Password patterns
    ]

    def __init__(
        self, ilspy_path: Optional[str] = None, timeout: int = 120, temp_dir: Optional[str] = None
    ):
        """
        初始化 ILSpy 适配器

        Args:
            ilspy_path: ilspycmd 可执行文件路径，默认查找 vendor/ 或 PATH
            timeout: 命令执行超时时间（秒）
            temp_dir: 临时文件目录
        """
        self._ilspy_path = ilspy_path
        self._timeout = timeout
        self._temp_dir = temp_dir or "/tmp/ilspy_decompile"
        self._resolved_path: Optional[str] = None

    @property
    def ilspy_executable(self) -> str:
        """解析 ILSpy 可执行文件路径"""
        if self._resolved_path:
            return self._resolved_path

        # 优先级: 1. 显式指定 2. vendor 目录 3. 系统 PATH
        search_paths = [
            self._ilspy_path,
            Path(__file__).parent.parent.parent.parent / "vendor" / "ilspy" / "ilspycmd",
            Path.home() / ".local" / "bin" / "ilspycmd",
        ]

        for path in search_paths:
            if path and Path(path).exists() and os.access(path, os.X_OK):
                self._resolved_path = str(path)
                return self._resolved_path

        # 最后尝试系统 PATH
        system_path = shutil.which("ilspycmd")
        if system_path:
            self._resolved_path = system_path
            return self._resolved_path

        raise DecompilerNotAvailableError(
            "ilspycmd 未找到。请下载 ILSpy CLI 并放置到 vendor/ilspy/ 目录，"
            "或添加到系统 PATH。下载地址: https://github.com/icsharpcode/ILSpy/releases"
        )

    def is_available(self) -> bool:
        """检查 ilspycmd 是否可用"""
        try:
            _ = self.ilspy_executable
            return True
        except DecompilerNotAvailableError:
            return False

    def _run_ilspy(self, args: List[str]) -> subprocess.CompletedProcess:
        """执行 ilspycmd 命令"""
        cmd = [self.ilspy_executable] + args

        try:
            result = subprocess.run(
                cmd,
                capture_output=True,
                text=True,
                timeout=self._timeout,
                env={**os.environ, "DOTNET_SYSTEM_GLOBALIZATION_INVARIANT": "1"},
            )
            return result
        except subprocess.TimeoutExpired as e:
            raise DecompilationError(f"反编译超时 ({self._timeout}s): {' '.join(cmd)}")
        except FileNotFoundError:
            raise DecompilerNotAvailableError(f"ilspycmd 不存在: {self.ilspy_executable}")

    def decompile_assembly(
        self, file_path: str, output_format: DecompilationFormat = DecompilationFormat.CSHARP
    ) -> DecompilationResult:
        """反编译整个程序集"""
        if not Path(file_path).exists():
            return DecompilationResult(success=False, error=f"文件不存在: {file_path}")

        # ilspycmd 参数映射
        format_args = {
            DecompilationFormat.CSHARP: [],  # 默认输出 C#
            DecompilationFormat.IL: ["-il"],
        }

        args = [file_path, "-o", "-"]  # -o - 表示输出到 stdout
        args.extend(format_args.get(output_format, []))

        try:
            result = self._run_ilspy(args)

            if result.returncode != 0:
                return DecompilationResult(success=False, error=f"ILSpy 返回错误: {result.stderr}")

            source_code = result.stdout

            # 提取敏感字符串
            sensitive_strings = self._extract_sensitive_strings(source_code)

            return DecompilationResult(
                success=True,
                source_code=source_code,
                strings=sensitive_strings,
                metadata={
                    "file_path": file_path,
                    "format": output_format.value,
                    "lines": len(source_code.splitlines()),
                },
            )
        except DecompilationError as e:
            return DecompilationResult(success=False, error=str(e))
        except Exception as e:
            return DecompilationResult(success=False, error=str(e))

    def decompile_type(
        self,
        file_path: str,
        type_name: str,
        output_format: DecompilationFormat = DecompilationFormat.CSHARP,
    ) -> DecompilationResult:
        """反编译指定类型"""
        args = [file_path, "-t", type_name, "-o", "-"]

        if output_format == DecompilationFormat.IL:
            args.append("-il")

        try:
            result = self._run_ilspy(args)

            if result.returncode != 0:
                return DecompilationResult(success=False, error=f"类型反编译失败: {result.stderr}")

            return DecompilationResult(
                success=True, source_code=result.stdout, metadata={"type_name": type_name}
            )
        except DecompilationError as e:
            return DecompilationResult(success=False, error=str(e))

    def list_types(self, file_path: str) -> List[DecompiledType]:
        """列出程序集中所有类型"""
        args = [file_path, "-l"]  # --list 参数

        try:
            result = self._run_ilspy(args)

            if result.returncode != 0:
                return []

            types = []
            for line in result.stdout.splitlines():
                line = line.strip()
                if not line or line.startswith("#"):
                    continue

                # 解析类型信息 (格式: namespace.ClassName : BaseClass, IInterface)
                types.append(self._parse_type_line(line))

            return types
        except DecompilationError:
            return []

    def _parse_type_line(self, line: str) -> DecompiledType:
        """解析类型列表行"""
        # 简单解析，实际格式可能更复杂
        parts = line.split(":")
        full_name = parts[0].strip()

        # 分离命名空间和类名
        if "." in full_name:
            namespace, name = full_name.rsplit(".", 1)
        else:
            namespace, name = "", full_name

        base_type = None
        interfaces = []

        if len(parts) > 1:
            inheritance = parts[1].strip()
            for item in inheritance.split(","):
                item = item.strip()
                if item.startswith("I") and item[1:2].isupper():
                    interfaces.append(item)
                elif not base_type:
                    base_type = item

        return DecompiledType(
            namespace=namespace,
            name=name,
            full_name=full_name,
            kind="class",  # 默认，实际需要更精确判断
            base_type=base_type,
            interfaces=interfaces,
        )

    def extract_strings(self, file_path: str, min_length: int = 4) -> List[str]:
        """提取程序集中的字符串常量"""
        # 先反编译，再从源码中提取
        result = self.decompile_assembly(file_path)

        if not result.success:
            return []

        return self._extract_all_strings(result.source_code, min_length)

    def _extract_all_strings(self, source_code: str, min_length: int) -> List[str]:
        """从源码中提取所有字符串字面量"""
        # 匹配 C# 字符串字面量
        string_pattern = re.compile(r'"([^"\\]*(\\.[^"\\]*)*)"')

        strings = []
        for match in string_pattern.finditer(source_code):
            s = match.group(1)
            if len(s) >= min_length:
                strings.append(s)

        return list(set(strings))  # 去重

    def _extract_sensitive_strings(self, source_code: str) -> List[str]:
        """提取敏感字符串（URL、API Key、密码等）"""
        sensitive = []

        for pattern in self.SENSITIVE_PATTERNS:
            matches = pattern.findall(source_code)
            sensitive.extend(matches)

        return list(set(sensitive))  # 去重
