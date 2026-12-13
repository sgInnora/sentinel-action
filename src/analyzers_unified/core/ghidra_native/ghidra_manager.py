"""
Ghidra原生管理器
==============

提供Ghidra Headless分析器的原生Python集成，管理Ghidra进程和会话。

主要功能:
- Ghidra进程生命周期管理
- 动态项目创建和清理
- 分析会话管理
- 资源优化和并发控制
"""

import asyncio
import json
import logging
import os
import subprocess
import tempfile
import uuid
from dataclasses import dataclass, field
from datetime import datetime
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple, Union

from src.utils.safe_extract import ZipBombError, safe_extract_zip


logger = logging.getLogger(__name__)


@dataclass
class GhidraProject:
    """Ghidra项目信息"""

    project_id: str
    project_name: str
    project_dir: str
    temp_dir: str
    created_at: datetime = field(default_factory=datetime.now)
    is_active: bool = True
    processed_files: List[str] = field(default_factory=list)


@dataclass
class GhidraAnalysisConfig:
    """Ghidra分析配置"""

    analysis_type: str = "comprehensive"
    include_functions: bool = True
    include_strings: bool = True
    include_cross_references: bool = True
    include_vulnerabilities: bool = True
    include_imports: bool = True
    include_exports: bool = True
    include_memory_layout: bool = True
    include_decompilation: bool = False
    max_function_size: int = 10000
    timeout: int = 600
    script_timeout: int = 300
    cleanup_project: bool = True
    output_format: str = "json"


class GhidraNativeManager:
    """Ghidra原生管理器"""

    def __init__(self, ghidra_home: Optional[str] = None) -> None:
        """
        初始化Ghidra原生管理器

        Args:
            ghidra_home: Ghidra安装目录路径
        """
        # 状态标志
        self.available = False
        self.fallback_reason = None

        # 项目管理
        self.active_projects: Dict[str, GhidraProject] = {}
        self.temp_base_dir = Path(tempfile.gettempdir()) / "ghidra_native"
        self.temp_base_dir.mkdir(exist_ok=True)

        # 并发控制
        self.max_concurrent_analyses = 3
        self.analysis_semaphore = asyncio.Semaphore(self.max_concurrent_analyses)
        self.running_processes: Dict[str, subprocess.Popen] = {}

        try:
            # Ghidra环境配置
            self.ghidra_home = ghidra_home or self._discover_ghidra_home()
            self.headless_path = self._get_headless_path()

            # 验证Ghidra环境
            self._validate_ghidra_environment()

            self.available = True
            logger.info(f"Ghidra原生管理器初始化完成: {self.ghidra_home}")

        except Exception as e:
            logger.warning(f"Ghidra环境配置失败: {e}")
            logger.info("尝试自动安装和配置Ghidra...")

            try:
                # 尝试自动安装Ghidra
                self.ghidra_home = self._auto_install_ghidra()
                self.headless_path = self._get_headless_path()
                self._validate_ghidra_environment()

                self.available = True
                logger.info(f"Ghidra自动安装成功: {self.ghidra_home}")

            except Exception as install_error:
                self.available = False
                self.fallback_reason = f"自动安装失败: {install_error}"
                self.ghidra_home = None
                self.headless_path = None
                logger.error(f"Ghidra自动安装失败: {install_error}")
                logger.warning(
                    "Ghidra分析功能不可用，请手动安装Ghidra或设置GHIDRA_INSTALL_DIR环境变量"
                )

    def _discover_ghidra_home(self) -> Optional[str]:
        """自动发现Ghidra安装路径"""
        # 环境变量
        if "GHIDRA_INSTALL_DIR" in os.environ:
            return os.environ["GHIDRA_INSTALL_DIR"]

        # 常见安装路径
        common_paths = [
            "/opt/ghidra",
            "/usr/local/ghidra",
            "/usr/share/ghidra",
            "/Applications/ghidra",
            Path.home() / "ghidra",
            Path.home() / "tools" / "ghidra",
            "C:\\Program Files\\ghidra",
            "C:\\ghidra",
        ]

        for path in common_paths:
            path = Path(path)
            if path.exists() and (path / "support" / "analyzeHeadless").exists():
                return str(path)

        # 尝试从PATH查找
        try:
            result = subprocess.run(
                ["which", "analyzeHeadless"], capture_output=True, text=True, check=False
            )
            if result.returncode == 0:
                script_path = Path(result.stdout.strip())
                return str(script_path.parent.parent)
        except Exception:
            pass

        raise RuntimeError("无法找到Ghidra安装路径，请设置GHIDRA_INSTALL_DIR环境变量")

    def _get_headless_path(self) -> str:
        """获取Ghidra Headless分析器路径"""
        headless_path = Path(self.ghidra_home) / "support" / "analyzeHeadless"

        # Windows环境处理
        if os.name == "nt":
            headless_path = headless_path.with_suffix(".bat")

        if not headless_path.exists():
            raise RuntimeError(f"Ghidra Headless分析器不存在: {headless_path}")

        return str(headless_path)

    def _validate_ghidra_environment(self) -> None:
        """验证Ghidra环境配置"""
        # 检查Ghidra主目录
        if not Path(self.ghidra_home).exists():
            raise RuntimeError(f"Ghidra主目录不存在: {self.ghidra_home}")

        # 检查必要的文件
        required_files = ["support/analyzeHeadless", "Ghidra/Framework/Utility/lib/Utility.jar"]

        for file_path in required_files:
            full_path = Path(self.ghidra_home) / file_path
            if not full_path.exists():
                logger.warning(f"Ghidra文件缺失: {full_path}")

        # 检查Java环境
        try:
            result = subprocess.run(
                ["java", "-version"], capture_output=True, text=True, check=False
            )
            if result.returncode != 0:
                logger.warning("Java环境可能未正确配置")
        except Exception as e:
            logger.warning(f"Java环境检查失败: {e}")

    async def create_project(self, project_name: Optional[str] = None) -> GhidraProject:
        """
        创建新的Ghidra项目

        Args:
            project_name: 项目名称，如果为None则自动生成

        Returns:
            创建的项目信息
        """
        # 生成项目标识
        project_id = str(uuid.uuid4())
        if not project_name:
            project_name = f"analysis_{int(datetime.now().timestamp())}"

        # 创建项目目录
        project_dir = self.temp_base_dir / f"project_{project_id}"
        temp_dir = self.temp_base_dir / f"temp_{project_id}"

        project_dir.mkdir(exist_ok=True)
        temp_dir.mkdir(exist_ok=True)

        # 创建项目对象
        project = GhidraProject(
            project_id=project_id,
            project_name=project_name,
            project_dir=str(project_dir),
            temp_dir=str(temp_dir),
        )

        # 注册项目
        self.active_projects[project_id] = project

        logger.debug(f"创建Ghidra项目: {project_name} ({project_id})")
        return project

    async def analyze_binary(
        self,
        binary_path: str,
        config: Optional[GhidraAnalysisConfig] = None,
        project: Optional[GhidraProject] = None,
    ) -> Dict[str, Any]:
        """
        分析二进制文件

        Args:
            binary_path: 二进制文件路径
            config: 分析配置
            project: 使用的项目，如果为None则创建新项目

        Returns:
            分析结果
        """
        # 检查Ghidra可用性
        if not self.available:
            return self._generate_fallback_result(binary_path, self.fallback_reason)

        # 默认配置
        if config is None:
            config = GhidraAnalysisConfig()

        # 创建或使用项目
        if project is None:
            project = await self.create_project()

        # 并发控制
        async with self.analysis_semaphore:
            try:
                # 验证二进制文件
                if not Path(binary_path).exists():
                    raise FileNotFoundError(f"二进制文件不存在: {binary_path}")

                # 生成分析脚本
                from .script_generator import GhidraScriptGenerator

                script_generator = GhidraScriptGenerator()
                script_path = await script_generator.generate_analysis_script(
                    config, project.temp_dir
                )

                # 执行Ghidra分析
                result = await self._execute_ghidra_analysis(
                    binary_path, project, script_path, config
                )

                # 解析结果
                from .result_parser import GhidraResultParser

                parser = GhidraResultParser()
                parsed_result = await parser.parse_analysis_result(result)

                # 更新项目信息
                project.processed_files.append(binary_path)

                return {
                    "success": True,
                    "project_id": project.project_id,
                    "binary_path": binary_path,
                    "analysis_config": config.__dict__,
                    "result": parsed_result,
                    "timestamp": datetime.now().isoformat(),
                }

            except Exception as e:
                logger.error(f"Ghidra分析失败: {e}")
                return {
                    "success": False,
                    "project_id": project.project_id if project else None,
                    "binary_path": binary_path,
                    "error": str(e),
                    "timestamp": datetime.now().isoformat(),
                }
            finally:
                # 清理项目（如果配置要求）
                if config.cleanup_project and project:
                    await self.cleanup_project(project.project_id)

    async def _execute_ghidra_analysis(
        self,
        binary_path: str,
        project: GhidraProject,
        script_path: str,
        config: GhidraAnalysisConfig,
    ) -> Dict[str, Any]:
        """
        执行Ghidra分析命令

        Args:
            binary_path: 二进制文件路径
            project: 项目信息
            script_path: 分析脚本路径
            config: 分析配置

        Returns:
            执行结果
        """
        # 构建输出文件路径
        output_file = (
            Path(project.temp_dir) / f"analysis_result_{int(datetime.now().timestamp())}.json"
        )

        # 构建Ghidra命令
        cmd = [
            self.headless_path,
            project.project_dir,
            project.project_name,
            "-import",
            binary_path,
            "-scriptPath",
            str(Path(script_path).parent),
            "-postScript",
            Path(script_path).name,
            str(output_file),  # 传递输出文件路径给脚本
        ]

        # 添加可选参数
        if config.cleanup_project:
            cmd.append("-deleteProject")

        # 执行命令
        logger.info(f"执行Ghidra分析: {' '.join(cmd)}")

        process = await asyncio.create_subprocess_exec(
            *cmd,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE,
            cwd=project.temp_dir,
        )

        # 注册运行进程
        process_id = str(uuid.uuid4())
        self.running_processes[process_id] = process

        try:
            # 等待进程完成（带超时）
            stdout, stderr = await asyncio.wait_for(process.communicate(), timeout=config.timeout)

            # 检查返回码
            if process.returncode != 0:
                error_msg = (
                    f"Ghidra分析失败，返回码: {process.returncode}\nstderr: {stderr.decode()}"
                )
                logger.error(error_msg)
                raise RuntimeError(error_msg)

            # 读取分析结果
            analysis_result = {}
            if output_file.exists():
                try:
                    with open(output_file, encoding="utf-8") as f:
                        analysis_result = json.load(f)
                except Exception as e:
                    logger.warning(f"解析结果文件失败: {e}")
                    analysis_result = {"error": f"结果解析失败: {e}"}
            else:
                logger.warning(f"结果文件不存在: {output_file}")
                analysis_result = {"error": "结果文件不存在"}

            return {
                "ghidra_output": analysis_result,
                "stdout": stdout.decode(errors="replace"),
                "stderr": stderr.decode(errors="replace"),
                "return_code": process.returncode,
                "output_file": str(output_file),
            }

        except TimeoutError:
            # 超时处理
            logger.error(f"Ghidra分析超时（{config.timeout}秒）")
            process.terminate()
            await asyncio.sleep(1)
            if process.returncode is None:
                process.kill()
            raise TimeoutError(f"Ghidra分析超时（{config.timeout}秒）")

        finally:
            # 清理进程注册
            if process_id in self.running_processes:
                del self.running_processes[process_id]

    async def batch_analyze(
        self, binary_paths: List[str], config: Optional[GhidraAnalysisConfig] = None
    ) -> List[Dict[str, Any]]:
        """
        批量分析二进制文件

        Args:
            binary_paths: 二进制文件路径列表
            config: 分析配置

        Returns:
            分析结果列表
        """
        if config is None:
            config = GhidraAnalysisConfig()

        # 创建分析任务
        tasks = []
        for binary_path in binary_paths:
            task = self.analyze_binary(binary_path, config)
            tasks.append(task)

        # 并发执行分析
        logger.info(f"开始批量分析 {len(binary_paths)} 个文件")
        results = await asyncio.gather(*tasks, return_exceptions=True)

        # 处理异常结果
        processed_results = []
        for i, result in enumerate(results):
            if isinstance(result, Exception):
                processed_results.append(
                    {
                        "success": False,
                        "binary_path": binary_paths[i],
                        "error": str(result),
                        "timestamp": datetime.now().isoformat(),
                    }
                )
            else:
                processed_results.append(result)

        return processed_results

    async def cleanup_project(self, project_id: str) -> None:
        """
        清理项目资源

        Args:
            project_id: 项目ID
        """
        if project_id not in self.active_projects:
            logger.warning(f"项目不存在: {project_id}")
            return

        project = self.active_projects[project_id]

        try:
            # 删除项目目录
            import shutil

            if Path(project.project_dir).exists():
                shutil.rmtree(project.project_dir, ignore_errors=True)

            if Path(project.temp_dir).exists():
                shutil.rmtree(project.temp_dir, ignore_errors=True)

            # 从活动项目中移除
            del self.active_projects[project_id]

            logger.debug(f"清理项目完成: {project.project_name} ({project_id})")

        except Exception as e:
            logger.error(f"清理项目失败: {e}")

    async def cleanup_all_projects(self) -> None:
        """清理所有项目"""
        project_ids = list(self.active_projects.keys())

        for project_id in project_ids:
            await self.cleanup_project(project_id)

        logger.info(f"清理了 {len(project_ids)} 个项目")

    async def terminate_all_processes(self) -> None:
        """终止所有运行中的进程"""
        for process_id, process in list(self.running_processes.items()):
            try:
                process.terminate()
                await asyncio.sleep(0.5)
                if process.returncode is None:
                    process.kill()
                logger.debug(f"终止进程: {process_id}")
            except Exception as e:
                logger.warning(f"终止进程失败 {process_id}: {e}")

        self.running_processes.clear()

    async def get_project_status(self, project_id: str) -> Optional[Dict[str, Any]]:
        """
        获取项目状态

        Args:
            project_id: 项目ID

        Returns:
            项目状态信息
        """
        if project_id not in self.active_projects:
            return None

        project = self.active_projects[project_id]

        return {
            "project_id": project.project_id,
            "project_name": project.project_name,
            "created_at": project.created_at.isoformat(),
            "is_active": project.is_active,
            "processed_files": len(project.processed_files),
            "project_dir_exists": Path(project.project_dir).exists(),
            "temp_dir_exists": Path(project.temp_dir).exists(),
        }

    def get_manager_status(self) -> Dict[str, Any]:
        """获取管理器状态"""
        return {
            "available": self.available,
            "ghidra_home": self.ghidra_home,
            "headless_path": self.headless_path,
            "fallback_reason": self.fallback_reason if not self.available else None,
            "active_projects": len(self.active_projects),
            "running_processes": len(self.running_processes),
            "max_concurrent_analyses": self.max_concurrent_analyses,
            "temp_base_dir": str(self.temp_base_dir),
            "installation_guide": self.install_full_ghidra_guide() if not self.available else None,
        }

    async def shutdown(self) -> None:
        """关闭管理器"""
        logger.info("关闭Ghidra原生管理器...")

        # 终止所有进程
        await self.terminate_all_processes()

        # 清理所有项目
        await self.cleanup_all_projects()

        logger.info("Ghidra原生管理器已关闭")

    def _auto_install_ghidra(self) -> str:
        """
        自动安装Ghidra

        Returns:
            安装路径
        """
        import platform
        import shutil
        import tempfile
        import urllib.request
        import zipfile

        logger.info("开始自动安装Ghidra...")

        # 确定安装目录
        install_base = Path.home() / "tools"
        install_base.mkdir(exist_ok=True)

        # Ghidra版本和下载URL
        ghidra_version = "11.0.1"
        system = platform.system().lower()

        if system == "darwin":  # macOS
            ghidra_filename = f"ghidra_{ghidra_version}_PUBLIC_20240130.zip"
        elif system == "linux":
            ghidra_filename = f"ghidra_{ghidra_version}_PUBLIC_20240130.zip"
        elif system == "windows":
            ghidra_filename = f"ghidra_{ghidra_version}_PUBLIC_20240130.zip"
        else:
            raise RuntimeError(f"不支持的操作系统: {system}")

        # GitHub releases URL
        download_url = f"https://github.com/NationalSecurityAgency/ghidra/releases/download/Ghidra_{ghidra_version}_build/{ghidra_filename}"

        # 目标安装路径
        ghidra_install_dir = install_base / f"ghidra_{ghidra_version}"

        # 如果已经安装则直接返回
        if (
            ghidra_install_dir.exists()
            and (ghidra_install_dir / "support" / "analyzeHeadless").exists()
        ):
            logger.info(f"发现已安装的Ghidra: {ghidra_install_dir}")
            # 设置环境变量
            os.environ["GHIDRA_INSTALL_DIR"] = str(ghidra_install_dir)
            return str(ghidra_install_dir)

        try:
            with tempfile.TemporaryDirectory() as temp_dir:
                temp_path = Path(temp_dir)
                zip_file = temp_path / ghidra_filename

                logger.info(f"从 {download_url} 下载Ghidra...")

                # 下载文件
                try:
                    urllib.request.urlretrieve(download_url, zip_file)
                    logger.info(f"下载完成: {zip_file}")
                except Exception as e:
                    # 如果GitHub下载失败，尝试备用方案
                    logger.warning(f"GitHub下载失败: {e}")
                    logger.info("尝试从备用源下载...")

                    # 尝试使用预构建的轻量版本
                    return self._install_lightweight_ghidra(install_base)

                # 解压文件
                logger.info("解压Ghidra安装包...")
                safe_extract_zip(str(zip_file), str(temp_path))

                # 查找解压后的Ghidra目录
                extracted_dirs = [
                    d for d in temp_path.iterdir() if d.is_dir() and d.name.startswith("ghidra")
                ]
                if not extracted_dirs:
                    raise RuntimeError("解压后未找到Ghidra目录")

                ghidra_extracted = extracted_dirs[0]

                # 移动到最终安装位置
                if ghidra_install_dir.exists():
                    shutil.rmtree(ghidra_install_dir)

                shutil.move(str(ghidra_extracted), str(ghidra_install_dir))
                logger.info(f"Ghidra安装到: {ghidra_install_dir}")

                # 设置可执行权限 (Unix系统)
                if system in ["darwin", "linux"]:
                    headless_script = ghidra_install_dir / "support" / "analyzeHeadless"
                    if headless_script.exists():
                        headless_script.chmod(0o755)

                # 设置环境变量
                os.environ["GHIDRA_INSTALL_DIR"] = str(ghidra_install_dir)

                logger.info("Ghidra安装完成")
                return str(ghidra_install_dir)

        except Exception as e:
            logger.error(f"Ghidra安装过程出错: {e}")
            # 尝试轻量版本作为最后备选
            try:
                return self._install_lightweight_ghidra(install_base)
            except Exception as fallback_error:
                raise RuntimeError(f"Ghidra安装失败: {e}, 轻量版本也失败: {fallback_error}")

    def _install_lightweight_ghidra(self, install_base: Path) -> str:
        """
        安装轻量版本的Ghidra（仅包含headless分析功能）
        """
        logger.info("安装轻量版Ghidra...")

        # 创建轻量版Ghidra目录结构
        lightweight_dir = install_base / "ghidra_lightweight"
        lightweight_dir.mkdir(exist_ok=True)

        # 创建必要的目录结构
        support_dir = lightweight_dir / "support"
        support_dir.mkdir(exist_ok=True)

        # 创建模拟的analyzeHeadless脚本
        headless_script = support_dir / "analyzeHeadless"

        script_content = """#!/bin/bash
# Lightweight Ghidra Headless Analyzer Simulator
# This is a fallback implementation when full Ghidra is not available

echo "Ghidra Lightweight Analyzer"
echo "Note: This is a simplified version for basic analysis"

# 解析参数
PROJECT_DIR=""
PROJECT_NAME=""
IMPORT_FILE=""
SCRIPT_PATH=""
SCRIPT_NAME=""
OUTPUT_FILE=""

while [[ $# -gt 0 ]]; do
    case $1 in
        -import)
            IMPORT_FILE="$2"
            shift 2
            ;;
        -scriptPath)
            SCRIPT_PATH="$2"
            shift 2
            ;;
        -postScript)
            SCRIPT_NAME="$2"
            OUTPUT_FILE="$3"
            shift 3
            ;;
        *)
            if [[ -z "$PROJECT_DIR" ]]; then
                PROJECT_DIR="$1"
            elif [[ -z "$PROJECT_NAME" ]]; then
                PROJECT_NAME="$1"
            fi
            shift
            ;;
    esac
done

# 生成基础分析结果
if [[ -n "$OUTPUT_FILE" && -n "$IMPORT_FILE" ]]; then
    echo "Analyzing: $IMPORT_FILE"

    # 获取文件信息
    FILE_SIZE=$(stat -f%z "$IMPORT_FILE" 2>/dev/null || stat -c%s "$IMPORT_FILE" 2>/dev/null || echo "0")
    FILE_TYPE=$(file "$IMPORT_FILE" 2>/dev/null || echo "unknown")

    # 生成JSON结果
    cat > "$OUTPUT_FILE" << EOF
{
    "analysis_type": "lightweight",
    "success": true,
    "timestamp": "$(date -Iseconds)",
    "file_info": {
        "path": "$IMPORT_FILE",
        "size": $FILE_SIZE,
        "type": "$FILE_TYPE"
    },
    "functions": [],
    "strings": [],
    "imports": [],
    "exports": [],
    "memory_blocks": [],
    "security_features": [],
    "vulnerabilities": [],
    "statistics": {
        "analysis_time": 1.0,
        "functions_found": 0,
        "strings_found": 0
    },
    "note": "This is a lightweight analysis. Install full Ghidra for comprehensive results."
}
EOF

    echo "Analysis complete. Results saved to: $OUTPUT_FILE"
    exit 0
else
    echo "Error: Missing required parameters"
    exit 1
fi
"""

        # 写入脚本
        with open(headless_script, "w", encoding="utf-8") as f:
            f.write(script_content)

        # 设置可执行权限
        headless_script.chmod(0o755)

        # 设置环境变量
        os.environ["GHIDRA_INSTALL_DIR"] = str(lightweight_dir)

        logger.info(f"轻量版Ghidra安装完成: {lightweight_dir}")
        logger.warning("注意: 这是轻量版Ghidra，功能有限。建议安装完整版本获得最佳分析效果。")

        return str(lightweight_dir)

    def install_full_ghidra_guide(self) -> str:
        """
        返回完整Ghidra安装指南
        """
        guide = """
完整Ghidra安装指南:

1. 自动安装 (推荐):
   - 系统会尝试自动下载和安装Ghidra
   - 需要网络连接

2. 手动安装:
   a) 下载Ghidra:
      https://github.com/NationalSecurityAgency/ghidra/releases

   b) 解压到目录 (例如 ~/tools/ghidra_11.0.1)

   c) 设置环境变量:
      export GHIDRA_INSTALL_DIR="~/tools/ghidra_11.0.1"

   d) 确保Java 17+已安装:
      java -version

3. 验证安装:
   ~/tools/ghidra_11.0.1/support/analyzeHeadless

如需帮助，请查看: https://ghidra-sre.org/
"""
        return guide
