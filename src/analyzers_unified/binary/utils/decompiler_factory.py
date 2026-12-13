#!/usr/bin/env python3
"""
反编译器工厂模块

提供统一的接口创建和管理不同类型的反编译器，支持多种后端，
包括基于历史性能的自适应选择、并行执行和结果标准化。
"""

import functools
import json
import logging
import os
import subprocess
import tempfile
import threading
import time
from collections.abc import Callable
from concurrent.futures import Future, ThreadPoolExecutor, as_completed
from enum import Enum, auto
from pathlib import Path
from typing import Any, Dict, List, Optional, Set, Tuple, Union

from .decompiler_cache_manager import DecompilerCacheManager
from .decompiler_result_processor import DecompilerResultProcessor

# 导入自定义组件
from .enhanced_file_type_detector import EnhancedFileTypeDetector


logger = logging.getLogger("binary_analyzer.decompiler_factory")


class DecompilerType(Enum):
    """反编译器类型枚举"""

    GHIDRA = auto()
    RADARE2 = auto()
    RETDEC = auto()
    SNOWMAN = auto()  # 暂未实现
    IDA = auto()  # 暂未实现
    BINARY_NINJA = auto()  # 暂未实现

    def __str__(self) -> Any:
        return self.name.lower()


class DecompilerStatus:
    """反编译器状态类"""

    def __init__(self) -> None:
        self.available = False
        self.version = None
        self.path = None
        self.success_rate = 0.0
        self.avg_time = 0.0
        self.total_runs = 0
        self.last_check = 0
        self.features = set()
        self.supported_formats = set()

    def to_dict(self) -> Dict[str, Any]:
        """转换为字典表示"""
        return {
            "available": self.available,
            "version": self.version,
            "path": self.path,
            "success_rate": self.success_rate,
            "avg_time": self.avg_time,
            "total_runs": self.total_runs,
            "last_check": self.last_check,
            "features": list(self.features),
            "supported_formats": list(self.supported_formats),
        }

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "DecompilerStatus":
        """从字典创建状态对象"""
        status = cls()
        status.available = data.get("available", False)
        status.version = data.get("version")
        status.path = data.get("path")
        status.success_rate = data.get("success_rate", 0.0)
        status.avg_time = data.get("avg_time", 0.0)
        status.total_runs = data.get("total_runs", 0)
        status.last_check = data.get("last_check", 0)
        status.features = set(data.get("features", []))
        status.supported_formats = set(data.get("supported_formats", []))
        return status


class DecompilerFactory:
    """反编译器工厂类，用于创建和管理不同类型的反编译器"""

    def __init__(
        self,
        cache_dir: str = "decompiler_cache",
        status_file: str = "decompiler_status.json",
        max_workers: int = 4,
        timeout: int = 300,
        auto_detect: bool = True,
        enable_cache: bool = True,
        decompiler_paths: Optional[Dict[str, str]] = None,
    ):
        """
        初始化反编译器工厂

        Args:
            cache_dir: 缓存目录
            status_file: 状态文件路径
            max_workers: 最大工作线程数
            timeout: 反编译超时（秒）
            auto_detect: 是否自动检测反编译器
            enable_cache: 是否启用缓存
            decompiler_paths: 反编译器路径字典
        """
        self.cache_dir = Path(cache_dir)
        self.status_file = self.cache_dir / status_file
        self.max_workers = max_workers
        self.timeout = timeout

        # 创建缓存目录
        self.cache_dir.mkdir(parents=True, exist_ok=True)

        # 初始化反编译器状态
        self.decompilers: Dict[DecompilerType, DecompilerStatus] = {}
        for decompiler_type in DecompilerType:
            self.decompilers[decompiler_type] = DecompilerStatus()

        # 配置反编译器路径
        self.decompiler_paths = decompiler_paths or {}

        # 初始化辅助组件
        self.file_detector = EnhancedFileTypeDetector(max_workers=2)
        self.result_processor = DecompilerResultProcessor()

        # 启用缓存
        self.enable_cache = enable_cache
        if self.enable_cache:
            self.cache_manager = DecompilerCacheManager(
                cache_dir=str(self.cache_dir / "results"), max_workers=2
            )
        else:
            self.cache_manager = None

        # 初始化线程池
        self._executor = ThreadPoolExecutor(max_workers=max_workers)

        # 锁和计数器
        self._status_lock = threading.RLock()
        self._run_count = 0

        # 文件类型与最佳反编译器映射
        self.file_type_mappings = {
            "pe": [DecompilerType.GHIDRA, DecompilerType.RADARE2, DecompilerType.RETDEC],
            "elf": [DecompilerType.GHIDRA, DecompilerType.RADARE2, DecompilerType.RETDEC],
            "macho": [DecompilerType.GHIDRA, DecompilerType.RADARE2],
            "class": [DecompilerType.GHIDRA, DecompilerType.RADARE2],
            "jar": [DecompilerType.GHIDRA],
            "apk": [DecompilerType.GHIDRA],
            "dex": [DecompilerType.GHIDRA, DecompilerType.RADARE2],
            "aar": [DecompilerType.GHIDRA],
            "so": [DecompilerType.GHIDRA, DecompilerType.RADARE2, DecompilerType.RETDEC],
            "o": [DecompilerType.GHIDRA, DecompilerType.RADARE2],
            "lib": [DecompilerType.GHIDRA, DecompilerType.RADARE2],
            "a": [DecompilerType.GHIDRA, DecompilerType.RADARE2],
            "dll": [DecompilerType.GHIDRA, DecompilerType.RADARE2],
            "exe": [DecompilerType.GHIDRA, DecompilerType.RADARE2, DecompilerType.RETDEC],
            "sys": [DecompilerType.GHIDRA, DecompilerType.RADARE2],
            "bin": [DecompilerType.GHIDRA, DecompilerType.RADARE2, DecompilerType.RETDEC],
        }

        # 加载状态信息
        self._load_status()

        # 自动检测反编译器
        if auto_detect:
            self.detect_decompilers()

        logger.info("反编译器工厂初始化完成")

    def _load_status(self) -> None:
        """加载反编译器状态"""
        if not self.status_file.exists():
            return

        try:
            with open(self.status_file, encoding="utf-8") as f:
                status_data = json.load(f)

            for decompiler_name, status_dict in status_data.items():
                try:
                    decompiler_type = DecompilerType[decompiler_name.upper()]
                    self.decompilers[decompiler_type] = DecompilerStatus.from_dict(status_dict)
                except (KeyError, ValueError):
                    logger.warning(f"未知的反编译器类型: {decompiler_name}")

            logger.debug("已加载反编译器状态信息")
        except (OSError, json.JSONDecodeError) as e:
            logger.warning(f"加载反编译器状态失败: {e}")

    def _save_status(self) -> None:
        """保存反编译器状态"""
        status_data = {}

        for decompiler_type, status in self.decompilers.items():
            status_data[decompiler_type.name.lower()] = status.to_dict()

        try:
            with open(self.status_file, "w", encoding="utf-8") as f:
                json.dump(status_data, f, indent=2)

            logger.debug("已保存反编译器状态信息")
        except OSError as e:
            logger.warning(f"保存反编译器状态失败: {e}")

    def detect_decompilers(self) -> None:
        """检测可用的反编译器"""
        logger.info("开始检测可用的反编译器...")

        futures = []

        # 提交所有检测任务
        for decompiler_type in DecompilerType:
            future = self._executor.submit(self._detect_decompiler, decompiler_type)
            futures.append((decompiler_type, future))

        # 等待所有任务完成
        for decompiler_type, future in futures:
            try:
                status = future.result()
                with self._status_lock:
                    self.decompilers[decompiler_type] = status
            except Exception as e:
                logger.error(f"检测反编译器 {decompiler_type} 时出错: {e}")

        # 保存状态
        self._save_status()

        # 输出检测结果
        available_count = sum(1 for status in self.decompilers.values() if status.available)
        logger.info(f"检测完成: 发现 {available_count} 个可用反编译器")

        # 打印详细信息
        for decompiler_type, status in self.decompilers.items():
            if status.available:
                logger.info(f"  {decompiler_type}: 版本 {status.version}, 路径 {status.path}")

    def _detect_decompiler(self, decompiler_type: DecompilerType) -> DecompilerStatus:
        """
        检测特定反编译器是否可用

        Args:
            decompiler_type: 反编译器类型

        Returns:
            反编译器状态对象
        """
        status = DecompilerStatus()
        status.last_check = time.time()

        # 获取可能的路径
        if decompiler_type.name.lower() in self.decompiler_paths:
            path = self.decompiler_paths[decompiler_type.name.lower()]
        else:
            path = self._get_default_path(decompiler_type)

        if not path:
            logger.debug(f"未找到反编译器 {decompiler_type} 的路径")
            return status

        # 检查反编译器类型
        if decompiler_type == DecompilerType.GHIDRA:
            status = self._detect_ghidra(path)
        elif decompiler_type == DecompilerType.RADARE2:
            status = self._detect_radare2(path)
        elif decompiler_type == DecompilerType.RETDEC:
            status = self._detect_retdec(path)
        # 其他反编译器的检测将在未来添加

        logger.debug(f"反编译器 {decompiler_type} 的检测结果: 可用={status.available}")
        return status

    def _get_default_path(self, decompiler_type: DecompilerType) -> Optional[str]:
        """获取反编译器的默认路径"""
        if decompiler_type == DecompilerType.GHIDRA:
            # 常见Ghidra安装路径
            potential_paths = [
                "/opt/ghidra",
                "/usr/local/ghidra",
                "/Applications/ghidra",
                "/Applications/Ghidra",
                os.path.expanduser("~/ghidra"),
                "C:\\Program Files\\Ghidra",
                "C:\\Ghidra",
                os.path.expanduser("~/tools/ghidra"),
            ]

            # 检查环境变量
            if "GHIDRA_INSTALL_DIR" in os.environ:
                potential_paths.insert(0, os.environ["GHIDRA_INSTALL_DIR"])

            # 查找ghidraRun脚本
            for base_path in potential_paths:
                if os.path.exists(base_path):
                    for item in os.listdir(base_path):
                        if os.path.isdir(os.path.join(base_path, item)) and item.startswith(
                            "ghidra_"
                        ):
                            script_path = os.path.join(
                                base_path, item, "support", "analyzeHeadless"
                            )
                            if os.path.exists(script_path):
                                return script_path

            # 查找PATH中的ghidraRun
            for path_dir in os.environ.get("PATH", "").split(os.pathsep):
                ghidra_path = os.path.join(path_dir, "analyzeHeadless")
                if os.path.exists(ghidra_path):
                    return ghidra_path

            return None

        if decompiler_type == DecompilerType.RADARE2:
            # 查找r2或radare2
            for cmd in ["r2", "radare2"]:
                try:
                    # 使用which或where命令查找可执行文件
                    if os.name == "posix":
                        proc = subprocess.run(["which", cmd], capture_output=True, text=True)
                    else:
                        proc = subprocess.run(["where", cmd], capture_output=True, text=True)

                    if proc.returncode == 0:
                        return proc.stdout.strip()
                except (subprocess.SubprocessError, FileNotFoundError):
                    pass

            # 检查常见安装路径
            potential_paths = [
                "/usr/bin/radare2",
                "/usr/local/bin/radare2",
                "/opt/radare2/bin/radare2",
                "C:\\Program Files\\radare2\\radare2.exe",
                os.path.expanduser("~/radare2/radare2"),
            ]

            for path in potential_paths:
                if os.path.exists(path):
                    return path

            return None

        if decompiler_type == DecompilerType.RETDEC:
            # 查找retdec-decompiler
            try:
                if os.name == "posix":
                    proc = subprocess.run(
                        ["which", "retdec-decompiler.py"], capture_output=True, text=True
                    )
                else:
                    proc = subprocess.run(
                        ["where", "retdec-decompiler.py"], capture_output=True, text=True
                    )

                if proc.returncode == 0:
                    return proc.stdout.strip()
            except (subprocess.SubprocessError, FileNotFoundError):
                pass

            # 检查常见安装路径
            potential_paths = [
                "/usr/bin/retdec-decompiler.py",
                "/usr/local/bin/retdec-decompiler.py",
                "/opt/retdec/bin/retdec-decompiler.py",
                "C:\\Program Files\\RetDec\\bin\\retdec-decompiler.py",
                os.path.expanduser("~/retdec/bin/retdec-decompiler.py"),
            ]

            for path in potential_paths:
                if os.path.exists(path):
                    return path

            return None

        # 其他反编译器的路径检测将在未来添加
        return None

    def _detect_ghidra(self, path: str) -> DecompilerStatus:
        """检测Ghidra反编译器"""
        status = DecompilerStatus()
        status.path = path

        try:
            # 创建临时项目目录
            with tempfile.TemporaryDirectory() as temp_dir:
                # 运行Ghidra headless模式
                cmd = [path, temp_dir, "TempProject", "-version"]

                proc = subprocess.run(cmd, capture_output=True, text=True, timeout=30)

                if proc.returncode == 0:
                    status.available = True

                    # 提取版本号
                    for line in proc.stdout.splitlines():
                        if "Ghidra version" in line:
                            status.version = line.split("Ghidra version")[-1].strip()
                            break

                    # 设置支持的文件格式
                    status.supported_formats = {
                        "pe",
                        "elf",
                        "macho",
                        "jar",
                        "class",
                        "dex",
                        "so",
                        "dll",
                        "exe",
                        "o",
                        "lib",
                        "a",
                        "bin",
                    }

                    # 设置功能特性
                    status.features = {
                        "decompile",
                        "disassemble",
                        "function_detection",
                        "type_reconstruction",
                        "struct_analysis",
                    }
        except (OSError, subprocess.SubprocessError, FileNotFoundError, TimeoutError) as e:
            logger.warning(f"检测Ghidra失败: {e}")

        return status

    def _detect_radare2(self, path: str) -> DecompilerStatus:
        """检测Radare2反编译器"""
        status = DecompilerStatus()
        status.path = path

        try:
            # 运行r2 -v
            cmd = [path, "-v"]
            proc = subprocess.run(cmd, capture_output=True, text=True, timeout=10)

            if proc.returncode == 0:
                status.available = True

                # 提取版本号
                first_line = proc.stdout.splitlines()[0]
                status.version = first_line.strip()

                # 设置支持的文件格式
                status.supported_formats = {
                    "pe",
                    "elf",
                    "macho",
                    "class",
                    "dex",
                    "so",
                    "dll",
                    "exe",
                    "o",
                    "lib",
                    "a",
                    "bin",
                }

                # 设置功能特性
                status.features = {
                    "decompile",
                    "disassemble",
                    "function_detection",
                    "graph_generation",
                }

                # 检查是否支持反编译（需要r2dec或r2ghidra插件）
                try:
                    cmd = [path, "-qc", "pdg?"]
                    proc = subprocess.run(cmd, capture_output=True, text=True, timeout=10)
                    if "Usage:" in proc.stdout:
                        status.features.add("decompile")
                except Exception:
                    pass
        except (subprocess.SubprocessError, FileNotFoundError, TimeoutError) as e:
            logger.warning(f"检测Radare2失败: {e}")

        return status

    def _detect_retdec(self, path: str) -> DecompilerStatus:
        """检测RetDec反编译器"""
        status = DecompilerStatus()
        status.path = path

        try:
            # 运行RetDec --help
            cmd = [path, "--help"]
            proc = subprocess.run(cmd, capture_output=True, text=True, timeout=10)

            if proc.returncode == 0 or "RetDec" in proc.stdout:
                status.available = True

                # 提取版本号
                for line in proc.stdout.splitlines():
                    if "RetDec version" in line:
                        status.version = line.split("version")[-1].strip()
                        break

                # 设置支持的文件格式
                status.supported_formats = {"pe", "elf", "so", "dll", "exe", "o", "a", "bin"}

                # 设置功能特性
                status.features = {"decompile", "function_detection", "type_reconstruction"}
        except (subprocess.SubprocessError, FileNotFoundError, TimeoutError) as e:
            logger.warning(f"检测RetDec失败: {e}")

        return status

    def get_available_decompilers(self) -> List[DecompilerType]:
        """获取所有可用的反编译器"""
        return [
            decompiler_type
            for decompiler_type, status in self.decompilers.items()
            if status.available
        ]

    def select_decompilers(
        self, file_path: str, prefer: Optional[List[DecompilerType]] = None
    ) -> List[DecompilerType]:
        """
        选择适合目标文件的反编译器

        Args:
            file_path: 二进制文件路径
            prefer: 优先使用的反编译器列表

        Returns:
            适合的反编译器类型列表，按优先级排序
        """
        if not os.path.exists(file_path):
            logger.error(f"文件不存在: {file_path}")
            return []

        # 检测文件类型
        file_type = self.file_detector.detect_type(file_path)
        logger.debug(f"检测到文件类型: {file_type}")

        # 获取所有可用的反编译器
        available_decompilers = self.get_available_decompilers()
        if not available_decompilers:
            logger.warning("没有可用的反编译器")
            return []

        # 如果指定了优先反编译器，先检查它们是否可用
        if prefer:
            preferred_available = [d for d in prefer if d in available_decompilers]
            if preferred_available:
                return preferred_available

        # 根据文件类型选择适合的反编译器
        if file_type in self.file_type_mappings:
            recommended = self.file_type_mappings[file_type]
            suitable = [d for d in recommended if d in available_decompilers]
            if suitable:
                return suitable

        # 如果没有特定的推荐，返回所有可用的反编译器
        # 根据历史性能排序
        with self._status_lock:
            sorted_decompilers = sorted(
                available_decompilers,
                key=lambda d: (self.decompilers[d].success_rate, -self.decompilers[d].avg_time),
                reverse=True,
            )

        return sorted_decompilers

    def decompile(
        self,
        file_path: str,
        function_name: Optional[str] = None,
        decompiler_type: Optional[DecompilerType] = None,
        options: Optional[Dict[str, Any]] = None,
    ) -> Dict[str, Any]:
        """
        反编译文件或函数

        Args:
            file_path: 二进制文件路径
            function_name: 函数名（可选）
            decompiler_type: 指定反编译器类型（可选）
            options: 反编译选项（可选）

        Returns:
            反编译结果
        """
        options = options or {}

        # 检查文件是否存在
        if not os.path.exists(file_path):
            return {"error": f"文件不存在: {file_path}", "success": False}

        # 检查缓存
        if self.enable_cache and self.cache_manager:
            if self.cache_manager.has_cache(
                file_path, function_name, str(decompiler_type) if decompiler_type else None, options
            ):
                logger.debug(f"使用缓存的反编译结果: {file_path}")
                cache_result = self.cache_manager.get_cache(
                    file_path,
                    function_name,
                    str(decompiler_type) if decompiler_type else None,
                    options,
                )
                if cache_result:
                    return cache_result

        # 如果未指定反编译器，选择最适合的
        if decompiler_type is None:
            suitable_decompilers = self.select_decompilers(file_path)
            if not suitable_decompilers:
                return {"error": "没有可用的反编译器", "success": False}

            # 使用多引擎并行尝试
            return self._decompile_multi_engine(
                file_path, function_name, suitable_decompilers, options
            )
        # 检查指定的反编译器是否可用
        if (
            decompiler_type not in self.decompilers
            or not self.decompilers[decompiler_type].available
        ):
            return {"error": f"反编译器 {decompiler_type} 不可用", "success": False}

        # 使用指定的反编译器
        return self._decompile_single_engine(file_path, function_name, decompiler_type, options)

    def _decompile_multi_engine(
        self,
        file_path: str,
        function_name: Optional[str],
        decompilers: List[DecompilerType],
        options: Dict[str, Any],
    ) -> Dict[str, Any]:
        """使用多个引擎并行反编译"""
        if not decompilers:
            return {"error": "没有可用的反编译器", "success": False}

        logger.debug(f"使用多引擎并行反编译: {file_path}")

        # 提交所有反编译任务
        futures: Dict[Future, DecompilerType] = {}
        for decompiler_type in decompilers:
            future = self._executor.submit(
                self._decompile_single_engine, file_path, function_name, decompiler_type, options
            )
            futures[future] = decompiler_type

        # 记录结果
        all_results = []
        best_result = None
        fastest_time = float("inf")

        # 等待第一个成功完成的任务
        for future in as_completed(futures):
            decompiler_type = futures[future]
            try:
                start_time = time.time()
                result = future.result()
                duration = time.time() - start_time

                # 记录结果
                result["decompiler"] = str(decompiler_type)
                result["duration"] = duration
                all_results.append(result)

                # 更新反编译器性能统计
                with self._status_lock:
                    status = self.decompilers[decompiler_type]
                    status.total_runs += 1

                    # 更新成功率
                    if result.get("success", False):
                        old_success_count = status.success_rate * status.total_runs
                        status.success_rate = (old_success_count + 1) / status.total_runs
                    else:
                        old_success_count = status.success_rate * status.total_runs
                        status.success_rate = old_success_count / status.total_runs

                    # 更新平均时间
                    if status.avg_time == 0:
                        status.avg_time = duration
                    else:
                        status.avg_time = (
                            status.avg_time * (status.total_runs - 1) + duration
                        ) / status.total_runs

                # 如果结果成功且比之前的快，记录为最佳结果
                if result.get("success", False) and duration < fastest_time:
                    best_result = result
                    fastest_time = duration

                # 如果已经找到了成功的结果，可以取消其他任务
                if best_result is not None:
                    for f in futures:
                        if not f.done():
                            f.cancel()
                    break

            except Exception as e:
                logger.warning(f"反编译器 {decompiler_type} 执行失败: {e}")

        # 如果没有成功的结果，返回第一个结果
        if best_result is None and all_results:
            best_result = all_results[0]
        elif best_result is None:
            best_result = {"error": "所有反编译器都失败了", "success": False}

        # 添加所有尝试的结果
        best_result["all_attempts"] = [
            {
                "decompiler": r.get("decompiler"),
                "success": r.get("success", False),
                "duration": r.get("duration"),
            }
            for r in all_results
        ]

        # 保存到缓存
        if self.enable_cache and self.cache_manager and best_result.get("success", False):
            self.cache_manager.save_cache(
                file_path, best_result, function_name, best_result.get("decompiler")
            )

        # 保存状态
        self._save_status()

        return best_result

    def _decompile_single_engine(
        self,
        file_path: str,
        function_name: Optional[str],
        decompiler_type: DecompilerType,
        options: Dict[str, Any],
    ) -> Dict[str, Any]:
        """使用单个引擎反编译"""
        logger.debug(f"使用 {decompiler_type} 反编译: {file_path}")

        # 获取反编译器状态
        with self._status_lock:
            status = self.decompilers[decompiler_type]
            if not status.available:
                return {"error": f"反编译器 {decompiler_type} 不可用", "success": False}

        start_time = time.time()

        try:
            # 根据反编译器类型调用不同的实现
            if decompiler_type == DecompilerType.GHIDRA:
                result = self._decompile_with_ghidra(file_path, function_name, status.path, options)
            elif decompiler_type == DecompilerType.RADARE2:
                result = self._decompile_with_radare2(
                    file_path, function_name, status.path, options
                )
            elif decompiler_type == DecompilerType.RETDEC:
                result = self._decompile_with_retdec(file_path, function_name, status.path, options)
            else:
                return {"error": f"不支持的反编译器类型: {decompiler_type}", "success": False}

            duration = time.time() - start_time
            result["duration"] = duration
            result["decompiler"] = str(decompiler_type)

            # 处理结果
            if "code" in result and result.get("success", False):
                processed_result = self.result_processor.process_result(
                    result["code"], str(decompiler_type), file_path, options
                )
                result.update(processed_result)

            # 保存到缓存
            if self.enable_cache and self.cache_manager and result.get("success", False):
                self.cache_manager.save_cache(
                    file_path, result, function_name, str(decompiler_type), options
                )

            return result

        except Exception as e:
            logger.error(f"反编译 {file_path} 时出错: {e}")
            return {
                "error": str(e),
                "success": False,
                "duration": time.time() - start_time,
                "decompiler": str(decompiler_type),
            }

    def _decompile_with_ghidra(
        self,
        file_path: str,
        function_name: Optional[str],
        ghidra_path: str,
        options: Dict[str, Any],
    ) -> Dict[str, Any]:
        """使用Ghidra反编译"""
        # 创建临时文件夹用于Ghidra项目
        with tempfile.TemporaryDirectory() as temp_dir:
            project_dir = os.path.join(temp_dir, "ghidra_project")
            os.makedirs(project_dir, exist_ok=True)

            # 输出文件
            output_file = os.path.join(temp_dir, "output.c")

            # 准备Ghidra命令行
            basename = os.path.basename(file_path)
            project_name = f"Project_{basename}"

            # 基本命令
            cmd = [
                ghidra_path,  # 脚本路径
                project_dir,  # 项目目录
                project_name,  # 项目名称
                "-import",  # 导入文件
                file_path,  # 要导入的文件
                "-overwrite",  # 覆盖已有项目
                "-scriptPath",
                temp_dir,  # 脚本路径
            ]

            # 根据是否指定函数名构建不同的命令
            if function_name:
                # 创建Ghidra导出单个函数的脚本
                script_content = f"""
import os
import ghidra.app.script.GhidraScript
import ghidra.program.model.symbol.SymbolType as SymbolType

def run():
    # 获取指定函数
    function = getFunction("{function_name}")
    if function is None:
        functions = getGlobalFunctions("{function_name}")
        if functions and len(functions) > 0:
            function = functions[0]
        else:
            print("ERROR: Function not found: {function_name}")
            return

    # 使用反编译器
    decompiler = createDecompiler(currentProgram)
    decompileResults = decompiler.decompileFunction(function, 30, monitor)

    if decompileResults is None:
        print("ERROR: Failed to decompile function")
        return

    # 获取反编译后的C代码
    cCode = decompileResults.getDecompiledFunction().getC()

    # 写入输出文件
    with open("{output_file.replace("\\", "\\\\")}", "w") as f:
        f.write(cCode)

    print("SUCCESS: Decompiled function written to output file")

run()
"""
                # 写入脚本文件
                script_file = os.path.join(temp_dir, "ExportFunction.java")
                with open(script_file, "w", encoding="utf-8") as f:
                    f.write(script_content)

                # 添加运行脚本参数
                cmd.extend(["-postScript", "ExportFunction.java"])
            else:
                # 创建导出所有反编译的脚本
                script_content = """
import os
import ghidra.app.script.GhidraScript
import ghidra.program.model.symbol.SymbolType as SymbolType

def run():
    # 获取所有函数
    functions = currentProgram.getFunctionManager().getFunctions(True)

    # 使用反编译器
    decompiler = createDecompiler(currentProgram)

    # 反编译所有函数并合并结果
    all_c_code = []

    for function in functions:
        decompileResults = decompiler.decompileFunction(function, 30, monitor)

        if decompileResults is not None:
            c_code = decompileResults.getDecompiledFunction().getC()
            all_c_code.append(c_code)

    # 写入输出文件
    with open("{}", "w", encoding="utf-8") as f:
        f.write("\\n\\n".join(all_c_code))

    print("SUCCESS: Decompiled all functions written to output file")

run()
""".format(output_file.replace("\\", "\\\\"))

                # 写入脚本文件
                script_file = os.path.join(temp_dir, "ExportAllFunctions.java")
                with open(script_file, "w", encoding="utf-8") as f:
                    f.write(script_content)

                # 添加运行脚本参数
                cmd.extend(["-postScript", "ExportAllFunctions.java"])

            # 添加额外选项
            analyze = options.get("analyze", True)
            if analyze:
                cmd.append("-analyze")

            # 执行命令
            try:
                proc = subprocess.run(cmd, capture_output=True, text=True, timeout=self.timeout)

                # 检查是否成功
                if os.path.exists(output_file):
                    with open(output_file, encoding="utf-8") as f:
                        code = f.read()

                    if code.strip():
                        return {"code": code, "success": True, "output": proc.stdout}

                # 如果没有输出文件或文件为空，返回错误
                return {
                    "error": "反编译失败，无法生成代码",
                    "output": proc.stdout,
                    "stderr": proc.stderr,
                    "success": False,
                }

            except subprocess.TimeoutExpired:
                return {"error": f"反编译超时(>{self.timeout}秒)", "success": False}
            except Exception as e:
                return {"error": f"反编译时出错: {e!s}", "success": False}

    def _decompile_with_radare2(
        self,
        file_path: str,
        function_name: Optional[str],
        radare2_path: str,
        options: Dict[str, Any],
    ) -> Dict[str, Any]:
        """使用Radare2反编译"""
        # 构建命令
        cmd = [radare2_path, "-q"]

        # 默认分析级别
        analyze_level = options.get("analyze_level", 2)
        cmd.extend([f"-a{analyze_level}", file_path])

        # 构建r2命令序列
        r2_commands = []

        # 分析文件
        r2_commands.append("aaa")

        # 根据是否指定函数名构建不同的命令
        if function_name:
            # 查找函数并反编译
            r2_commands.append(f"s sym.{function_name}")
            r2_commands.append(f"s func.{function_name}")
            r2_commands.append(f"sf {function_name}")
            r2_commands.append("pdf")  # 反汇编函数
            r2_commands.append("pdg")  # 使用r2dec或r2ghidra反编译
        else:
            # 反编译所有函数
            r2_commands.append("afl")  # 列出所有函数
            r2_commands.append("pdga")  # 反编译所有函数

        # 退出r2
        r2_commands.append("q")

        # 使用管道传递命令
        cmd_input = "\n".join(r2_commands)

        try:
            # 执行命令
            proc = subprocess.run(
                cmd, input=cmd_input, capture_output=True, text=True, timeout=self.timeout
            )

            # 检查输出
            if proc.returncode == 0 and proc.stdout.strip():
                # 处理输出文本
                code = proc.stdout.strip()

                # 检查是否找到函数
                if function_name and "Cannot find function" in code:
                    return {
                        "error": f"找不到函数: {function_name}",
                        "success": False,
                        "output": code,
                    }

                return {"code": code, "success": True, "output": code}
            return {"error": "反编译失败，无法生成代码", "stderr": proc.stderr, "success": False}

        except subprocess.TimeoutExpired:
            return {"error": f"反编译超时(>{self.timeout}秒)", "success": False}
        except Exception as e:
            return {"error": f"反编译时出错: {e!s}", "success": False}

    def _decompile_with_retdec(
        self,
        file_path: str,
        function_name: Optional[str],
        retdec_path: str,
        options: Dict[str, Any],
    ) -> Dict[str, Any]:
        """使用RetDec反编译"""
        # 创建临时文件夹用于输出
        with tempfile.TemporaryDirectory() as temp_dir:
            output_file = os.path.join(temp_dir, "output.c")

            # 构建基本命令
            cmd = [retdec_path, file_path, "-o", output_file]

            # 如果指定了函数名，添加对应选项
            if function_name:
                cmd.extend(["--select-functions", function_name])

            # 添加其他选项
            if "select_ranges" in options:
                cmd.extend(["--select-ranges", options["select_ranges"]])

            if "select_decode_only" in options:
                cmd.extend(["--select-decode-only", options["select_decode_only"]])

            # 执行命令
            try:
                proc = subprocess.run(cmd, capture_output=True, text=True, timeout=self.timeout)

                # 检查输出文件是否存在
                if os.path.exists(output_file):
                    with open(output_file, encoding="utf-8") as f:
                        code = f.read()

                    if code.strip():
                        return {"code": code, "success": True, "output": proc.stdout}

                # 如果没有输出文件或文件为空，返回错误
                return {
                    "error": "反编译失败，无法生成代码",
                    "stdout": proc.stdout,
                    "stderr": proc.stderr,
                    "success": False,
                }

            except subprocess.TimeoutExpired:
                return {"error": f"反编译超时(>{self.timeout}秒)", "success": False}
            except Exception as e:
                return {"error": f"反编译时出错: {e!s}", "success": False}

    def get_stats(self) -> Dict[str, Any]:
        """获取反编译器统计信息"""
        stats = {
            "available_decompilers": len(self.get_available_decompilers()),
            "total_runs": self._run_count,
            "decompilers": {},
        }

        # 添加各个反编译器的统计信息
        for decompiler_type, status in self.decompilers.items():
            if status.available:
                stats["decompilers"][decompiler_type.name.lower()] = {
                    "success_rate": status.success_rate,
                    "avg_time": status.avg_time,
                    "total_runs": status.total_runs,
                    "version": status.version,
                }

        # 添加缓存统计信息
        if self.enable_cache and self.cache_manager:
            stats["cache"] = self.cache_manager.get_stats()

        return stats

    def clear_cache(self) -> bool:
        """清除所有缓存"""
        if self.enable_cache and self.cache_manager:
            return self.cache_manager.clear_all()
        return False

    def shutdown(self) -> None:
        """关闭反编译器工厂，释放资源"""
        # 保存状态
        self._save_status()

        # 关闭线程池
        self._executor.shutdown()

        # 关闭文件检测器
        self.file_detector.shutdown()

        # 关闭缓存管理器
        if self.enable_cache and self.cache_manager:
            self.cache_manager.shutdown()

        logger.info("反编译器工厂已关闭")

    def __del__(self) -> None:
        """析构函数，确保资源释放"""
        try:
            self.shutdown()
        except Exception:
            pass


# 导出
__all__ = ["DecompilerFactory", "DecompilerType"]
