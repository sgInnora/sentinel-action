"""
Innora-Sentinel Sandbox Module
=============================

Comprehensive sandbox integration for:
- Linux Sandbox (gVisor, Kata Containers)
- CAPE Sandbox (Windows malware analysis)
- Behavior Monitoring & Analysis
- Automation & Batch Processing

Exports:
- LinuxSandboxManager, SandboxConfig, SandboxType
- CapeApiClient, CapeConfig, CapeReportParser
- EnhancedBehaviorMonitor, SandboxAutomationEngine
"""

from .automation_engine import (
    BatchConfig,
    SandboxAutomationEngine,
    TaskPriority,
    TaskQueue,
    create_automation_engine,
)
from .behavior_monitor import (
    AnomalyDetector,
    EnhancedBehaviorMonitor,
    InjectionDetector,
    create_behavior_monitor,
)
from .cape_adapter import AnalysisMode, CapeAdapter, CapeAdapterConfig, create_cape_adapter
from .cape_api_client import (
    CapeApiClient,
    CapeApiError,
    CapeAuthenticationError,
    CapeConfig,
    CapeConnectionError,
    CapeException,
    CapeRateLimitError,
    CapeReportError,
    CapeReportNotReadyError,
    CapeReportParseError,
    CapeTaskError,
    CapeTaskFailedError,
    CapeTaskNotFoundError,
    CapeTimeoutError,
    SubmitOptions,
    TaskStatus,
    create_cape_client,
)
from .cape_report_parser import (
    IOC,
    CapeReport,
    CapeReportParser,
    EvasionIndicator,
    FileOperation,
    MITREMapper,
    NetworkConnection,
    ProcessInfo,
    RegistryChange,
    Severity,
    Signature,
    Verdict,
    parse_cape_report,
    parse_cape_report_file,
)
from .linux_sandbox import (
    GvisorExecutor,
    KataExecutor,
    LinuxSandboxManager,
    NetworkIsolation,
    SandboxConfig,
    SandboxResult,
    SandboxStatus,
    SandboxType,
    create_sandbox_manager,
)


__all__ = [
    # Linux Sandbox
    "LinuxSandboxManager",
    "SandboxConfig",
    "SandboxType",
    "SandboxStatus",
    "SandboxResult",
    "GvisorExecutor",
    "KataExecutor",
    "NetworkIsolation",
    "create_sandbox_manager",
    # CAPE Client
    "CapeApiClient",
    "CapeConfig",
    "SubmitOptions",
    "TaskStatus",
    "CapeException",
    "CapeApiError",
    "CapeAuthenticationError",
    "CapeRateLimitError",
    "CapeConnectionError",
    "CapeTimeoutError",
    "CapeTaskError",
    "CapeTaskNotFoundError",
    "CapeTaskFailedError",
    "CapeReportError",
    "CapeReportNotReadyError",
    "CapeReportParseError",
    "create_cape_client",
    # CAPE Parser
    "CapeReportParser",
    "CapeReport",
    "ProcessInfo",
    "FileOperation",
    "NetworkConnection",
    "RegistryChange",
    "Signature",
    "EvasionIndicator",
    "IOC",
    "Severity",
    "Verdict",
    "MITREMapper",
    "parse_cape_report",
    "parse_cape_report_file",
    # CAPE Adapter
    "CapeAdapter",
    "CapeAdapterConfig",
    "AnalysisMode",
    "create_cape_adapter",
    # Behavior Monitor
    "EnhancedBehaviorMonitor",
    "InjectionDetector",
    "AnomalyDetector",
    "create_behavior_monitor",
    # Automation
    "SandboxAutomationEngine",
    "TaskQueue",
    "BatchConfig",
    "TaskPriority",
    "create_automation_engine",
]
