#!/usr/bin/env python3

"""
iOS应用安全分析自动测试框架

提供自动化测试环境和工具，用于对iOS应用进行全面的安全分析。
支持自动化测试用例执行、结果验证和报告生成。

作者: Claude
日期: 2025-05-01
"""

import configparser
import json
import logging
import multiprocessing
import os
import shutil
import subprocess
import sys
import tempfile
import time
from collections.abc import Callable
from datetime import datetime
from enum import Enum
from pathlib import Path
from typing import Any, Dict, List, Optional, Set, Tuple, Union


# 配置日志
logging.basicConfig(
    level=logging.INFO, format="%(asctime)s - %(name)s - %(levelname)s - %(message)s"
)
logger = logging.getLogger("ios_automated_test_framework")


class TestStatus(Enum):
    """测试状态枚举"""

    NOT_STARTED = "not_started"
    RUNNING = "running"
    PASSED = "passed"
    FAILED = "failed"
    ERROR = "error"
    SKIPPED = "skipped"
    TIMEOUT = "timeout"


class TestPriority(Enum):
    """测试优先级枚举"""

    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"


class IOSTestCase:
    """iOS应用安全测试用例基类"""

    def __init__(
        self,
        test_id: str,
        name: str,
        description: str = "",
        priority: TestPriority = TestPriority.MEDIUM,
        tags: List[str] = None,
    ):
        """
        初始化测试用例

        Args:
            test_id: 测试唯一标识符
            name: 测试名称
            description: 测试描述
            priority: 测试优先级
            tags: 测试标签
        """
        self.test_id = test_id
        self.name = name
        self.description = description
        self.priority = priority
        self.tags = tags or []

        self.status = TestStatus.NOT_STARTED
        self.start_time = None
        self.end_time = None
        self.duration = None
        self.error_message = None
        self.result_data = {}

    def setup(self, context: Dict[str, Any]) -> bool:
        """
        测试前的准备工作

        Args:
            context: 测试上下文

        Returns:
            准备是否成功
        """
        return True

    def run(self, context: Dict[str, Any]) -> bool:
        """
        执行测试

        Args:
            context: 测试上下文

        Returns:
            测试是否通过
        """
        raise NotImplementedError("测试用例必须实现run方法")

    def teardown(self, context: Dict[str, Any]) -> None:
        """
        测试后的清理工作

        Args:
            context: 测试上下文
        """
        pass

    def execute(self, context: Dict[str, Any]) -> Dict[str, Any]:
        """
        执行完整的测试流程

        Args:
            context: 测试上下文

        Returns:
            测试结果
        """
        self.status = TestStatus.RUNNING
        self.start_time = datetime.now()

        try:
            # 准备测试环境
            if not self.setup(context):
                self.status = TestStatus.ERROR
                self.error_message = "测试准备失败"
                logger.error(f"测试 {self.test_id} 准备失败")
            else:
                # 执行测试
                result = self.run(context)
                self.status = TestStatus.PASSED if result else TestStatus.FAILED
        except Exception as e:
            self.status = TestStatus.ERROR
            self.error_message = str(e)
            logger.exception(f"测试 {self.test_id} 执行出错: {e}")
        finally:
            # 清理测试环境
            try:
                self.teardown(context)
            except Exception as e:
                logger.error(f"测试 {self.test_id} 清理失败: {e}")

            self.end_time = datetime.now()
            self.duration = (self.end_time - self.start_time).total_seconds()

        # 返回测试结果
        result = {
            "test_id": self.test_id,
            "name": self.name,
            "description": self.description,
            "priority": self.priority.value,
            "tags": self.tags,
            "status": self.status.value,
            "start_time": self.start_time.isoformat() if self.start_time else None,
            "end_time": self.end_time.isoformat() if self.end_time else None,
            "duration": self.duration,
            "error_message": self.error_message,
            "result_data": self.result_data,
        }

        return result


class PrivateAPIDetectionTestCase(IOSTestCase):
    """私有API检测测试用例"""

    def __init__(self, detection_config: Dict[str, Any] = None) -> None:
        """
        初始化私有API检测测试用例

        Args:
            detection_config: 检测配置
        """
        super().__init__(
            test_id="IOS_SECURITY_TEST_001",
            name="私有API使用检测",
            description="检测应用是否使用了私有API，并评估风险",
            priority=TestPriority.HIGH,
            tags=["private_api", "app_store", "security"],
        )
        self.detection_config = detection_config or {}

    def run(self, context: Dict[str, Any]) -> bool:
        """
        执行私有API检测测试

        Args:
            context: 测试上下文

        Returns:
            测试是否通过
        """
        logger.info("开始执行私有API检测测试")

        # 获取应用信息
        app_dir = context.get("app_dir")
        executable_path = context.get("executable_path")

        if not app_dir or not executable_path:
            self.error_message = "缺少应用目录或可执行文件路径"
            return False

        # 导入私有API检测器
        try:
            from ..private_api.detector import PrivateAPIDetector

            # 合并配置
            config = {**self.detection_config, **context.get("detector_config", {})}

            # 创建检测器
            detector = PrivateAPIDetector(config)

            # 分析应用
            options = context.get("analysis_options", {})
            result = detector.analyze_app(app_dir, executable_path, options)

            # 保存结果数据
            self.result_data = result

            # 检查是否有高风险API
            high_risk_detected = False
            for category, info in result.get("risk_categories", {}).items():
                if info.get("severity") == "high" and info.get("count", 0) > 0:
                    high_risk_detected = True
                    break

            # 测试通过条件：无高风险私有API使用
            test_passed = not high_risk_detected

            # 记录测试结果
            logger.info(f"私有API检测测试完成, {'通过' if test_passed else '未通过'}")
            logger.info(f"检测到 {result.get('total_private_apis', 0)} 个私有API")

            # 生成报告
            report_format = context.get("report_format", "json")
            report_path = context.get("report_dir")

            if report_path:
                os.makedirs(report_path, exist_ok=True)
                report_file = os.path.join(report_path, f"private_api_report.{report_format}")

                report_content = detector.generate_report(result, format=report_format)
                with open(report_file, "w", encoding="utf-8") as f:
                    f.write(report_content)
                logger.info(f"生成私有API检测报告: {report_file}")

            return test_passed

        except Exception as e:
            self.error_message = f"私有API检测失败: {e!s}"
            logger.exception("私有API检测测试出错")
            return False


class JailbreakDetectionTestCase(IOSTestCase):
    """越狱检测机制测试用例"""

    def __init__(self) -> None:
        """初始化越狱检测测试用例"""
        super().__init__(
            test_id="IOS_SECURITY_TEST_002",
            name="越狱检测机制测试",
            description="测试应用的越狱检测机制是否充分",
            priority=TestPriority.HIGH,
            tags=["jailbreak", "security", "ios"],
        )

    def run(self, context: Dict[str, Any]) -> bool:
        """
        执行越狱检测测试

        Args:
            context: 测试上下文

        Returns:
            测试是否通过
        """
        logger.info("开始执行越狱检测机制测试")

        # 获取应用信息
        app_dir = context.get("app_dir")
        executable_path = context.get("executable_path")

        if not app_dir or not executable_path:
            self.error_message = "缺少应用目录或可执行文件路径"
            return False

        # 导入越狱检测分析器
        try:
            # 这里假设已经实现了越狱检测分析器
            from ..jailbreak_detection.analyzer import JailbreakDetectionAnalyzer

            # 创建分析器
            analyzer = JailbreakDetectionAnalyzer()

            # 分析应用
            result = analyzer.analyze(app_dir, executable_path)

            # 保存结果数据
            self.result_data = result

            # 测试通过条件：实现了足够的越狱检测机制
            detection_count = result.get("detection_mechanisms_count", 0)
            required_count = context.get("required_jailbreak_detection_count", 3)

            test_passed = detection_count >= required_count

            # 记录测试结果
            logger.info(f"越狱检测机制测试完成, {'通过' if test_passed else '未通过'}")
            logger.info(f"检测到 {detection_count} 种越狱检测机制")

            return test_passed

        except ImportError:
            self.error_message = "越狱检测分析器未实现"
            logger.error("越狱检测分析器未实现，测试跳过")
            self.status = TestStatus.SKIPPED
            return False
        except Exception as e:
            self.error_message = f"越狱检测测试失败: {e!s}"
            logger.exception("越狱检测测试出错")
            return False


class DataStorageSecurityTestCase(IOSTestCase):
    """数据存储安全测试用例"""

    def __init__(self) -> None:
        """初始化数据存储安全测试用例"""
        super().__init__(
            test_id="IOS_SECURITY_TEST_003",
            name="数据存储安全测试",
            description="测试应用的数据存储安全性",
            priority=TestPriority.HIGH,
            tags=["data_security", "storage", "ios"],
        )

    def run(self, context: Dict[str, Any]) -> bool:
        """
        执行数据存储安全测试

        Args:
            context: 测试上下文

        Returns:
            测试是否通过
        """
        logger.info("开始执行数据存储安全测试")

        # 获取应用信息
        app_dir = context.get("app_dir")
        sandbox_dir = context.get("sandbox_dir")

        if not app_dir:
            self.error_message = "缺少应用目录"
            return False

        # 这里需要沙盒目录模拟应用的数据存储
        if not sandbox_dir:
            logger.warning("未提供沙盒目录，使用临时目录模拟")
            sandbox_dir = tempfile.mkdtemp(prefix="ios_sandbox_")
            context["temp_sandbox_dir"] = sandbox_dir

        # 导入数据存储安全分析器
        try:
            # 这里假设已经实现了数据存储安全分析器
            from ..sandbox.data_security import DataSecurityAnalyzer

            # 创建分析器
            analyzer = DataSecurityAnalyzer()

            # 分析应用
            result = analyzer.analyze(app_dir, sandbox_dir)

            # 保存结果数据
            self.result_data = result

            # 测试通过条件：无高风险数据存储问题
            high_risk_issues = result.get("high_risk_issues", [])
            test_passed = len(high_risk_issues) == 0

            # 记录测试结果
            logger.info(f"数据存储安全测试完成, {'通过' if test_passed else '未通过'}")
            logger.info(f"检测到 {len(high_risk_issues)} 个高风险数据存储问题")

            return test_passed

        except ImportError:
            self.error_message = "数据存储安全分析器未实现"
            logger.error("数据存储安全分析器未实现，测试跳过")
            self.status = TestStatus.SKIPPED
            return False
        except Exception as e:
            self.error_message = f"数据存储安全测试失败: {e!s}"
            logger.exception("数据存储安全测试出错")
            return False

    def teardown(self, context: Dict[str, Any]) -> None:
        """清理临时沙盒目录"""
        temp_sandbox_dir = context.get("temp_sandbox_dir")
        if temp_sandbox_dir and os.path.exists(temp_sandbox_dir):
            try:
                shutil.rmtree(temp_sandbox_dir)
                logger.info(f"已清理临时沙盒目录: {temp_sandbox_dir}")
            except Exception as e:
                logger.error(f"清理临时沙盒目录失败: {e}")


class NetworkSecurityTestCase(IOSTestCase):
    """网络安全测试用例"""

    def __init__(self) -> None:
        """初始化网络安全测试用例"""
        super().__init__(
            test_id="IOS_SECURITY_TEST_004",
            name="网络安全测试",
            description="测试应用的网络通信安全性",
            priority=TestPriority.HIGH,
            tags=["network", "security", "ios"],
        )

    def run(self, context: Dict[str, Any]) -> bool:
        """
        执行网络安全测试

        Args:
            context: 测试上下文

        Returns:
            测试是否通过
        """
        logger.info("开始执行网络安全测试")

        # 获取应用信息
        app_dir = context.get("app_dir")
        executable_path = context.get("executable_path")

        if not app_dir or not executable_path:
            self.error_message = "缺少应用目录或可执行文件路径"
            return False

        # 导入网络安全分析器
        try:
            # 这里假设已经实现了网络安全分析器
            from ..network_security.analyzer import NetworkSecurityAnalyzer

            # 创建分析器
            analyzer = NetworkSecurityAnalyzer()

            # 分析应用
            result = analyzer.analyze(app_dir, executable_path)

            # 保存结果数据
            self.result_data = result

            # 测试通过条件：无高风险网络安全问题
            high_risk_issues = result.get("high_risk_issues", [])
            test_passed = len(high_risk_issues) == 0

            # 记录测试结果
            logger.info(f"网络安全测试完成, {'通过' if test_passed else '未通过'}")
            logger.info(f"检测到 {len(high_risk_issues)} 个高风险网络安全问题")

            return test_passed

        except ImportError:
            self.error_message = "网络安全分析器未实现"
            logger.error("网络安全分析器未实现，测试跳过")
            self.status = TestStatus.SKIPPED
            return False
        except Exception as e:
            self.error_message = f"网络安全测试失败: {e!s}"
            logger.exception("网络安全测试出错")
            return False


class AutomatedTestFramework:
    """iOS应用自动化测试框架"""

    def __init__(self, config_path: Optional[str] = None) -> None:
        """
        初始化自动化测试框架

        Args:
            config_path: 配置文件路径
        """
        self.config = {}
        self.test_cases = []
        self.results = {}

        # 加载配置
        if config_path and os.path.exists(config_path):
            self._load_config(config_path)

    def _load_config(self, config_path: str) -> None:
        """
        加载配置文件

        Args:
            config_path: 配置文件路径
        """
        logger.info(f"加载配置文件: {config_path}")

        try:
            if config_path.endswith(".json"):
                with open(config_path, encoding="utf-8") as f:
                    self.config = json.load(f)
            elif config_path.endswith(".ini"):
                config = configparser.ConfigParser()
                config.read(config_path)

                # 转换为字典
                self.config = {}
                for section in config.sections():
                    self.config[section] = {}
                    for key, value in config[section].items():
                        self.config[section][key] = value
            else:
                logger.error(f"不支持的配置文件格式: {config_path}")
        except Exception as e:
            logger.error(f"加载配置文件失败: {e}")

    def add_test_case(self, test_case: IOSTestCase) -> None:
        """
        添加测试用例

        Args:
            test_case: 测试用例
        """
        self.test_cases.append(test_case)

    def add_test_cases(self, test_cases: List[IOSTestCase]) -> None:
        """
        批量添加测试用例

        Args:
            test_cases: 测试用例列表
        """
        self.test_cases.extend(test_cases)

    def run_tests(self, context: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
        """
        运行所有测试用例

        Args:
            context: 测试上下文

        Returns:
            测试结果
        """
        logger.info("开始运行测试套件")

        # 合并上下文
        context = context or {}
        if "framework" in self.config:
            context.update(self.config.get("framework", {}))

        # 准备测试环境
        self._prepare_test_environment(context)

        # 运行测试用例
        start_time = datetime.now()

        test_results = []
        for test_case in self.test_cases:
            logger.info(f"运行测试用例: {test_case.test_id} - {test_case.name}")
            result = test_case.execute(context)
            test_results.append(result)

        end_time = datetime.now()
        duration = (end_time - start_time).total_seconds()

        # 汇总测试结果
        summary = {
            "start_time": start_time.isoformat(),
            "end_time": end_time.isoformat(),
            "duration": duration,
            "total_tests": len(self.test_cases),
            "passed": sum(1 for r in test_results if r["status"] == TestStatus.PASSED.value),
            "failed": sum(1 for r in test_results if r["status"] == TestStatus.FAILED.value),
            "error": sum(1 for r in test_results if r["status"] == TestStatus.ERROR.value),
            "skipped": sum(1 for r in test_results if r["status"] == TestStatus.SKIPPED.value),
            "timeout": sum(1 for r in test_results if r["status"] == TestStatus.TIMEOUT.value),
        }

        # 生成结果报告
        result = {"summary": summary, "tests": test_results}

        # 保存结果
        self.results = result

        # 清理测试环境
        self._cleanup_test_environment(context)

        # 生成报告
        report_dir = context.get("report_dir")
        if report_dir:
            self.generate_report(report_dir)

        logger.info("测试套件执行完成")
        logger.info(
            f"总共: {summary['total_tests']}, 通过: {summary['passed']}, 失败: {summary['failed']}, 错误: {summary['error']}, 跳过: {summary['skipped']}"
        )

        return result

    def _prepare_test_environment(self, context: Dict[str, Any]) -> None:
        """
        准备测试环境

        Args:
            context: 测试上下文
        """
        logger.info("准备测试环境")

        # 创建报告目录
        report_dir = context.get("report_dir")
        if report_dir:
            os.makedirs(report_dir, exist_ok=True)

        # 准备设备环境(如果需要)
        device_id = context.get("device_id")
        if device_id:
            logger.info(f"准备设备: {device_id}")
            # 这里添加设备准备代码

    def _cleanup_test_environment(self, context: Dict[str, Any]) -> None:
        """
        清理测试环境

        Args:
            context: 测试上下文
        """
        logger.info("清理测试环境")

        # 清理临时文件
        temp_dir = context.get("temp_dir")
        if temp_dir and os.path.exists(temp_dir):
            try:
                shutil.rmtree(temp_dir)
                logger.info(f"已清理临时目录: {temp_dir}")
            except Exception as e:
                logger.error(f"清理临时目录失败: {e}")

    def generate_report(self, report_dir: str) -> str:
        """
        生成测试报告

        Args:
            report_dir: 报告目录

        Returns:
            报告文件路径
        """
        logger.info(f"生成测试报告到: {report_dir}")

        # 确保目录存在
        os.makedirs(report_dir, exist_ok=True)

        # 生成HTML报告
        html_report_path = os.path.join(
            report_dir, f"ios_security_test_report_{datetime.now().strftime('%Y%m%d_%H%M%S')}.html"
        )

        try:
            with open(html_report_path, "w", encoding="utf-8") as f:
                f.write(self._generate_html_report())

            logger.info(f"HTML报告已生成: {html_report_path}")

            # 同时生成JSON报告
            json_report_path = html_report_path.replace(".html", ".json")
            with open(json_report_path, "w", encoding="utf-8") as f:
                json.dump(self.results, f, indent=2)

            logger.info(f"JSON报告已生成: {json_report_path}")

            return html_report_path
        except Exception as e:
            logger.error(f"生成报告失败: {e}")
            return ""

    def _generate_html_report(self) -> str:
        """
        生成HTML格式的报告

        Returns:
            HTML报告内容
        """
        summary = self.results.get("summary", {})
        tests = self.results.get("tests", [])

        # 生成HTML报告
        html = f"""<!DOCTYPE html>
<html lang="zh-CN">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>iOS应用安全分析报告</title>
    <style>
        body {{ font-family: Arial, sans-serif; line-height: 1.6; margin: 0; padding: 20px; color: #333; }}
        h1, h2, h3 {{ color: #2c3e50; }}
        .container {{ max-width: 1200px; margin: 0 auto; }}
        .summary {{ background-color: #f8f9fa; border-radius: 5px; padding: 15px; margin-bottom: 20px; }}
        .summary h2 {{ margin-top: 0; }}
        .stats {{ display: flex; flex-wrap: wrap; gap: 10px; }}
        .stat-item {{ background: #fff; border: 1px solid #ddd; border-radius: 5px; padding: 10px; flex: 1; min-width: 120px; }}
        .passed {{ background-color: #d4edda; color: #155724; }}
        .failed {{ background-color: #f8d7da; color: #721c24; }}
        .error {{ background-color: #f8d7da; color: #721c24; }}
        .skipped {{ background-color: #fff3cd; color: #856404; }}
        .test-case {{ background-color: #fff; border: 1px solid #ddd; border-radius: 5px; padding: 15px; margin-bottom: 15px; }}
        .test-header {{ display: flex; justify-content: space-between; align-items: center; }}
        .test-title {{ margin: 0; }}
        .test-status {{ font-weight: bold; padding: 5px 10px; border-radius: 3px; }}
        .test-status.passed {{ background-color: #d4edda; color: #155724; }}
        .test-status.failed {{ background-color: #f8d7da; color: #721c24; }}
        .test-status.error {{ background-color: #f8d7da; color: #721c24; }}
        .test-status.skipped {{ background-color: #fff3cd; color: #856404; }}
        .test-details {{ margin-top: 10px; }}
        .test-info {{ margin-bottom: 10px; }}
        .test-info span {{ font-weight: bold; }}
        .error-message {{ background-color: #f8d7da; color: #721c24; padding: 10px; border-radius: 5px; margin-top: 10px; }}
        .result-data {{ background-color: #f8f9fa; padding: 10px; border-radius: 5px; margin-top: 10px; }}
        .risk-category {{ margin-top: 5px; padding: 5px; border-radius: 3px; }}
        .risk-high {{ background-color: #f8d7da; }}
        .risk-medium {{ background-color: #fff3cd; }}
        .risk-low {{ background-color: #d4edda; }}
        .collapsible {{ cursor: pointer; }}
        .content {{ display: none; overflow: hidden; }}
    </style>
</head>
<body>
    <div class="container">
        <h1>iOS应用安全分析报告</h1>
        <p>生成时间: {datetime.now().strftime("%Y-%m-%d %H:%M:%S")}</p>

        <div class="summary">
            <h2>测试摘要</h2>
            <div class="stats">
                <div class="stat-item">
                    <h3>总测试数</h3>
                    <p>{summary.get("total_tests", 0)}</p>
                </div>
                <div class="stat-item passed">
                    <h3>通过</h3>
                    <p>{summary.get("passed", 0)}</p>
                </div>
                <div class="stat-item failed">
                    <h3>失败</h3>
                    <p>{summary.get("failed", 0)}</p>
                </div>
                <div class="stat-item error">
                    <h3>错误</h3>
                    <p>{summary.get("error", 0)}</p>
                </div>
                <div class="stat-item skipped">
                    <h3>跳过</h3>
                    <p>{summary.get("skipped", 0)}</p>
                </div>
            </div>
            <p>开始时间: {summary.get("start_time", "")}</p>
            <p>结束时间: {summary.get("end_time", "")}</p>
            <p>总耗时: {summary.get("duration", 0):.2f} 秒</p>
        </div>

        <h2>测试详情</h2>
"""

        # 添加每个测试用例的详情
        for test in tests:
            status = test.get("status", "")
            html += f"""
        <div class="test-case">
            <div class="test-header">
                <h3 class="test-title">{test.get("test_id", "")} - {test.get("name", "")}</h3>
                <span class="test-status {status}">{status.upper()}</span>
            </div>
            <div class="test-details">
                <p>{test.get("description", "")}</p>
                <div class="test-info">
                    <p><span>优先级:</span> {test.get("priority", "")}</p>
                    <p><span>标签:</span> {", ".join(test.get("tags", []))}</p>
                    <p><span>开始时间:</span> {test.get("start_time", "")}</p>
                    <p><span>结束时间:</span> {test.get("end_time", "")}</p>
                    <p><span>耗时:</span> {test.get("duration", 0):.2f} 秒</p>
                </div>

                {f'<div class="error-message"><strong>错误信息:</strong> {test.get("error_message", "")}</div>' if test.get("error_message") else ""}

                <button class="collapsible">查看详细结果数据</button>
                <div class="content">
                    <div class="result-data">
"""

            # 处理结果数据
            result_data = test.get("result_data", {})

            # 私有API检测结果
            if "detected_apis" in result_data:
                apis = result_data.get("detected_apis", [])
                html += f"""
                        <h4>检测到的私有API ({len(apis)})</h4>
"""
                if apis:
                    html += """
                        <table border="1" cellpadding="5" cellspacing="0" style="border-collapse: collapse; width: 100%;">
                            <tr>
                                <th>API</th>
                                <th>框架</th>
                                <th>位置</th>
                                <th>风险类别</th>
                            </tr>
"""
                    for api in apis[:10]:  # 限制显示数量
                        risk_category = api.get("risk_category", "")
                        risk_class = ""
                        if (
                            risk_category.startswith("REJECTION")
                            or risk_category.startswith("PRIVACY")
                            or risk_category.startswith("SECURITY")
                        ):
                            risk_class = "risk-high"
                        elif risk_category.startswith("STABILITY") or risk_category.startswith(
                            "COMPATIBILITY"
                        ):
                            risk_class = "risk-medium"
                        else:
                            risk_class = "risk-low"

                        html += f"""
                            <tr>
                                <td>{api.get("api", "")}</td>
                                <td>{api.get("framework", "")}</td>
                                <td>{api.get("location", "")}</td>
                                <td class="{risk_class}">{risk_category}</td>
                            </tr>
"""
                    if len(apis) > 10:
                        html += f"""
                            <tr>
                                <td colspan="4">还有 {len(apis) - 10} 个API未显示...</td>
                            </tr>
"""
                    html += """
                        </table>
"""

                # 风险类别
                risk_categories = result_data.get("risk_categories", {})
                if risk_categories:
                    html += """
                        <h4>风险类别</h4>
                        <table border="1" cellpadding="5" cellspacing="0" style="border-collapse: collapse; width: 100%;">
                            <tr>
                                <th>类别</th>
                                <th>描述</th>
                                <th>严重性</th>
                                <th>API数量</th>
                            </tr>
"""
                    for category, info in risk_categories.items():
                        severity = info.get("severity", "")
                        risk_class = (
                            "risk-high"
                            if severity == "high"
                            else "risk-medium"
                            if severity == "medium"
                            else "risk-low"
                        )

                        html += f"""
                            <tr>
                                <td>{category}</td>
                                <td>{info.get("description", "")}</td>
                                <td class="{risk_class}">{severity}</td>
                                <td>{info.get("count", 0)}</td>
                            </tr>
"""
                    html += """
                        </table>
"""

                # 建议
                recommendations = result_data.get("recommendations", [])
                if recommendations:
                    html += """
                        <h4>安全建议</h4>
                        <table border="1" cellpadding="5" cellspacing="0" style="border-collapse: collapse; width: 100%;">
                            <tr>
                                <th>ID</th>
                                <th>标题</th>
                                <th>描述</th>
                                <th>优先级</th>
                            </tr>
"""
                    for rec in recommendations:
                        priority = rec.get("priority", "")
                        priority_class = (
                            "risk-high"
                            if priority == "high"
                            else "risk-medium"
                            if priority == "medium"
                            else "risk-low"
                        )

                        html += f"""
                            <tr>
                                <td>{rec.get("id", "")}</td>
                                <td>{rec.get("title", "")}</td>
                                <td>{rec.get("description", "")}</td>
                                <td class="{priority_class}">{priority}</td>
                            </tr>
"""
                    html += """
                        </table>
"""

            html += """
                    </div>
                </div>
            </div>
        </div>
"""

        # 结束HTML
        html += """
    </div>

    <script>
        var coll = document.getElementsByClassName("collapsible");
        var i;

        for (i = 0; i < coll.length; i++) {
            coll[i].addEventListener("click", function() {
                this.classList.toggle("active");
                var content = this.nextElementSibling;
                if (content.style.display === "block") {
                    content.style.display = "none";
                    this.textContent = "查看详细结果数据";
                } else {
                    content.style.display = "block";
                    this.textContent = "隐藏详细结果数据";
                }
            });
        }
    </script>
</body>
</html>
"""

        return html


def create_default_test_suite() -> AutomatedTestFramework:
    """
    创建默认的测试套件

    Returns:
        测试框架实例
    """
    framework = AutomatedTestFramework()

    # 添加测试用例
    framework.add_test_cases(
        [
            PrivateAPIDetectionTestCase(),
            JailbreakDetectionTestCase(),
            DataStorageSecurityTestCase(),
            NetworkSecurityTestCase(),
        ]
    )

    return framework


if __name__ == "__main__":
    # 示例：如何使用自动化测试框架
    import argparse

    # 命令行参数解析
    parser = argparse.ArgumentParser(description="iOS应用安全分析自动测试框架")
    parser.add_argument("--app-dir", required=True, help="iOS应用目录路径")
    parser.add_argument("--exec-path", required=True, help="iOS应用可执行文件路径")
    parser.add_argument("--report-dir", default="./reports", help="报告输出目录")
    parser.add_argument("--config", help="配置文件路径")
    parser.add_argument("--device", help="设备ID")

    args = parser.parse_args()

    # 创建测试框架
    framework = (
        create_default_test_suite() if not args.config else AutomatedTestFramework(args.config)
    )

    # 准备测试上下文
    context = {
        "app_dir": args.app_dir,
        "executable_path": args.exec_path,
        "report_dir": args.report_dir,
        "device_id": args.device,
    }

    # 运行测试
    result = framework.run_tests(context)

    # 检查测试结果
    summary = result.get("summary", {})
    if summary.get("failed", 0) > 0 or summary.get("error", 0) > 0:
        sys.exit(1)
    else:
        sys.exit(0)
