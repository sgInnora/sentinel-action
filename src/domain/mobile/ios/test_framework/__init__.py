#!/usr/bin/env python3

"""
iOS应用安全分析自动测试框架

提供自动化测试环境和工具，用于对iOS应用进行全面的安全分析。
支持自动化测试用例执行、结果验证和报告生成。

作者: Claude
日期: 2025-05-01
"""

from .automated_test_framework import (
    AutomatedTestFramework,
    DataStorageSecurityTestCase,
    IOSTestCase,
    JailbreakDetectionTestCase,
    NetworkSecurityTestCase,
    PrivateAPIDetectionTestCase,
    TestPriority,
    TestStatus,
    create_default_test_suite,
)


__all__ = [
    "TestStatus",
    "TestPriority",
    "IOSTestCase",
    "PrivateAPIDetectionTestCase",
    "JailbreakDetectionTestCase",
    "DataStorageSecurityTestCase",
    "NetworkSecurityTestCase",
    "AutomatedTestFramework",
    "create_default_test_suite",
]
