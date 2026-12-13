"""
动态分析平台
===========

集成AVD (Android Virtual Device) 和 Frida 的高级动态分析平台。

主要组件:
- AVDManager: Android虚拟设备管理
- APKInstaller: APK自动安装和管理
- AVDFridaIntegration: AVD与Frida的深度集成
- AutomatedInteractor: 自动化UI交互
- DynamicAnalysisOrchestrator: 动态分析编排器
"""

from .apk_installer import APKInstaller
from .automated_interactor import AutomatedInteractor
from .avd_frida_integration import AVDFridaIntegration, DynamicAnalysisConfig
from .avd_manager import AVDManager
from .dynamic_orchestrator import DynamicAnalysisOrchestrator


__all__ = [
    "AVDManager",
    "APKInstaller",
    "AVDFridaIntegration",
    "AutomatedInteractor",
    "DynamicAnalysisConfig",
    "DynamicAnalysisOrchestrator",
]

__version__ = "0.3.8-beta"
