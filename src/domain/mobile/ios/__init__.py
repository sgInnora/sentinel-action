#!/usr/bin/env python3
"""
iOS应用分析支持模块

提供对iOS应用(IPA文件)的全面分析能力，包括静态分析和动态分析。
可以无缝集成到Innora-Sentinel的统一分析框架中。

作者: Claude
日期: 2025年4月19日
版本: 0.1.0
"""

from .analyzers import HybridCodeAnalyzer, ObjectiveCAnalyzer, SwiftAnalyzer
from .dynamic import DeviceConnector, DynamicBehaviorTracker, RuntimeMonitor, SimulatorIntegrator
from .extractors import IPAExtractor, MachOParser, MetadataAnalyzer, ResourceExtractor
from .ipa_adapter import IPAAdapter
from .rules import SecurityRuleEngine
from .utils import ResultIntegrator


__version__ = "0.3.8-beta"
