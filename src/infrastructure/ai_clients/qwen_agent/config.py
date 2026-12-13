#!/usr/bin/env python3
"""
Qwen-Agent集成配置模块
-----------------

提供Qwen-Agent多智能体框架的配置管理，支持与现有AI架构的无缝集成。

作者: Claude
日期: 2025-05-29
"""

import json
import logging
import os
from dataclasses import dataclass, field
from enum import Enum
from typing import Any, Dict, List, Optional, Union


# 配置日志
logger = logging.getLogger(__name__)


class QwenAgentType(Enum):
    """Qwen Agent类型枚举"""

    APK_ANALYZER = "apk_analyzer"  # APK分析专家
    BINARY_ANALYZER = "binary_analyzer"  # 二进制分析专家
    SECURITY_EXPERT = "security_expert"  # 安全专家
    VULNERABILITY_HUNTER = "vuln_hunter"  # 漏洞发现专家
    CODE_REVIEWER = "code_reviewer"  # 代码审查专家
    REPORT_GENERATOR = "report_generator"  # 报告生成专家
    COORDINATOR = "coordinator"  # 协调器


class QwenModelConfig(Enum):
    """Qwen模型配置枚举"""

    QWEN_TURBO = "qwen-turbo"
    QWEN_PLUS = "qwen-plus"
    QWEN_MAX = "qwen-max"
    QWEN_MAX_LONGCONTEXT = "qwen-max-longcontext"
    QWEN_VL_PLUS = "qwen-vl-plus"
    QWEN_VL_MAX = "qwen-vl-max"
    LOCAL_QWEN = "local-qwen"


@dataclass
class QwenAgentConfig:
    """Qwen Agent配置类"""

    # 基本配置
    agent_name: str
    agent_type: QwenAgentType
    model: QwenModelConfig = QwenModelConfig.QWEN_TURBO

    # API配置
    api_key: Optional[str] = None
    api_base: Optional[str] = None

    # 模型参数
    temperature: float = 0.7
    max_tokens: int = 4000
    top_p: float = 0.9

    # Agent特定配置
    system_prompt: Optional[str] = None
    tools: List[str] = field(default_factory=list)
    capabilities: List[str] = field(default_factory=list)

    # 协作配置
    can_delegate: bool = True
    max_delegation_depth: int = 3
    collaboration_priority: int = 1

    # 性能配置
    parallel_processing: bool = True
    batch_size: int = 5
    timeout: int = 120

    # 缓存配置
    enable_cache: bool = True
    cache_ttl: int = 3600

    def to_dict(self) -> Dict[str, Any]:
        """转换为字典"""
        return {
            "agent_name": self.agent_name,
            "agent_type": self.agent_type.value,
            "model": self.model.value,
            "api_key": self.api_key,
            "api_base": self.api_base,
            "temperature": self.temperature,
            "max_tokens": self.max_tokens,
            "top_p": self.top_p,
            "system_prompt": self.system_prompt,
            "tools": self.tools,
            "capabilities": self.capabilities,
            "can_delegate": self.can_delegate,
            "max_delegation_depth": self.max_delegation_depth,
            "collaboration_priority": self.collaboration_priority,
            "parallel_processing": self.parallel_processing,
            "batch_size": self.batch_size,
            "timeout": self.timeout,
            "enable_cache": self.enable_cache,
            "cache_ttl": self.cache_ttl,
        }

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "QwenAgentConfig":
        """从字典创建配置"""
        return cls(
            agent_name=data["agent_name"],
            agent_type=QwenAgentType(data["agent_type"]),
            model=QwenModelConfig(data.get("model", QwenModelConfig.QWEN_TURBO.value)),
            api_key=data.get("api_key"),
            api_base=data.get("api_base"),
            temperature=data.get("temperature", 0.7),
            max_tokens=data.get("max_tokens", 4000),
            top_p=data.get("top_p", 0.9),
            system_prompt=data.get("system_prompt"),
            tools=data.get("tools", []),
            capabilities=data.get("capabilities", []),
            can_delegate=data.get("can_delegate", True),
            max_delegation_depth=data.get("max_delegation_depth", 3),
            collaboration_priority=data.get("collaboration_priority", 1),
            parallel_processing=data.get("parallel_processing", True),
            batch_size=data.get("batch_size", 5),
            timeout=data.get("timeout", 120),
            enable_cache=data.get("enable_cache", True),
            cache_ttl=data.get("cache_ttl", 3600),
        )


@dataclass
class QwenMultiAgentConfig:
    """Qwen多智能体配置类"""

    # 协作模式
    coordination_mode: str = "hierarchical"  # hierarchical, peer_to_peer, hybrid

    # 任务分配策略
    task_allocation_strategy: str = (
        "capability_based"  # capability_based, load_balanced, priority_based
    )

    # 通信配置
    communication_protocol: str = "direct"  # direct, message_queue, event_driven
    max_concurrent_agents: int = 5

    # 结果聚合
    result_aggregation_method: str = "weighted_voting"  # weighted_voting, consensus, best_result
    confidence_threshold: float = 0.8

    # 监控配置
    enable_monitoring: bool = True
    log_agent_interactions: bool = True
    performance_tracking: bool = True

    # 故障处理
    enable_failover: bool = True
    max_retry_attempts: int = 3
    fallback_strategy: str = "single_agent"  # single_agent, simplified_pipeline

    def to_dict(self) -> Dict[str, Any]:
        """转换为字典"""
        return {
            "coordination_mode": self.coordination_mode,
            "task_allocation_strategy": self.task_allocation_strategy,
            "communication_protocol": self.communication_protocol,
            "max_concurrent_agents": self.max_concurrent_agents,
            "result_aggregation_method": self.result_aggregation_method,
            "confidence_threshold": self.confidence_threshold,
            "enable_monitoring": self.enable_monitoring,
            "log_agent_interactions": self.log_agent_interactions,
            "performance_tracking": self.performance_tracking,
            "enable_failover": self.enable_failover,
            "max_retry_attempts": self.max_retry_attempts,
            "fallback_strategy": self.fallback_strategy,
        }


class QwenAgentConfigManager:
    """Qwen Agent配置管理器"""

    def __init__(self, config_file: Optional[str] = None) -> None:
        """
        初始化配置管理器

        Args:
            config_file: 配置文件路径
        """
        self.config_file = config_file
        self.agents_config: Dict[str, QwenAgentConfig] = {}
        self.multi_agent_config = QwenMultiAgentConfig()

        # 从环境变量获取默认API配置
        self.default_api_key = (
            os.getenv("DASHSCOPE_API_KEY")
            or os.getenv("QIANWEN_API_KEY")
            or os.getenv("QWEN_API_KEY")
            or self._load_from_dotenv("DASHSCOPE_API_KEY")
        )
        self.default_api_base = os.getenv(
            "DASHSCOPE_API_BASE", "https://dashscope.aliyuncs.com/api/v1"
        )

        # 加载配置
        if config_file and os.path.exists(config_file):
            self.load_from_file(config_file)
        else:
            self._create_default_agents()

    def _create_default_agents(self) -> None:
        """创建默认的智能体配置"""

        # APK分析专家
        self.agents_config["apk_analyzer"] = QwenAgentConfig(
            agent_name="APK分析专家",
            agent_type=QwenAgentType.APK_ANALYZER,
            model=QwenModelConfig.QWEN_PLUS,
            api_key=self.default_api_key,
            api_base=self.default_api_base,
            temperature=0.3,  # 低温度保证精确性
            max_tokens=6000,
            system_prompt="""你是一位APK安全分析专家，专门负责Android应用程序包的深度安全分析。

你的核心能力包括：
1. APK结构分析：Manifest文件、资源文件、DEX字节码分析
2. 权限分析：危险权限检测、权限滥用分析
3. 组件安全：Activity、Service、BroadcastReceiver、ContentProvider安全检查
4. 代码混淆：混淆检测、反混淆分析
5. 恶意行为识别：恶意代码模式、后门检测、隐私泄露
6. 加固检测：壳检测、反调试、完整性校验
7. 网络安全：SSL Pinning、证书验证、网络通信安全

分析时请：
- 提供详细的技术分析报告
- 指出具体的安全风险和CVSS评分
- 给出可执行的修复建议
- 考虑OWASP MASVS标准""",
            tools=[
                "apk_parser",
                "manifest_analyzer",
                "dex_analyzer",
                "permission_checker",
                "code_scanner",
            ],
            capabilities=[
                "apk_analysis",
                "permission_analysis",
                "code_analysis",
                "vulnerability_detection",
            ],
            collaboration_priority=1,
        )

        # 二进制分析专家
        self.agents_config["binary_analyzer"] = QwenAgentConfig(
            agent_name="二进制分析专家",
            agent_type=QwenAgentType.BINARY_ANALYZER,
            model=QwenModelConfig.QWEN_MAX,
            api_key=self.default_api_key,
            api_base=self.default_api_base,
            temperature=0.2,  # 极低温度保证技术精确性
            max_tokens=8000,
            system_prompt="""你是一位二进制安全分析专家，专门负责各种二进制文件的深度安全分析。

你的核心能力包括：
1. 文件格式分析：ELF、PE、Mach-O、DEX、OAT等格式
2. 反汇编分析：汇编代码理解、控制流分析、数据流分析
3. 漏洞挖掘：缓冲区溢出、整数溢出、格式化字符串、UAF等
4. 恶意代码分析：病毒、木马、后门、Rootkit检测
5. 加壳脱壳：UPX、ASPack、Themida等壳的识别和处理
6. 动态分析：调试、Hook、内存分析、行为监控
7. 密码学分析：加密算法识别、密钥管理、随机数分析

分析工具整合：
- Radare2：反汇编和逆向分析
- Ghidra：静态分析和反编译
- GDB：动态调试和内存分析
- YARA：恶意代码规则匹配
- Frida：动态instrumentation

分析时请：
- 提供详细的技术分析和汇编代码解释
- 识别安全漏洞并评估利用难度
- 给出具体的利用场景和防护建议
- 遵循CVE标准进行漏洞分类""",
            tools=["radare2", "ghidra", "gdb", "yara", "frida", "binary_scanner"],
            capabilities=[
                "binary_analysis",
                "reverse_engineering",
                "vulnerability_research",
                "malware_analysis",
            ],
            collaboration_priority=1,
        )

        # 安全专家协调器
        self.agents_config["security_expert"] = QwenAgentConfig(
            agent_name="安全专家协调器",
            agent_type=QwenAgentType.SECURITY_EXPERT,
            model=QwenModelConfig.QWEN_MAX_LONGCONTEXT,
            api_key=self.default_api_key,
            api_base=self.default_api_base,
            temperature=0.5,
            max_tokens=10000,
            system_prompt="""你是一位资深的网络安全专家，负责协调各专业agent的工作并提供综合安全评估。

你的职责包括：
1. 任务分解：将复杂的安全分析任务分解为子任务
2. 专家调度：根据任务类型调用相应的专业agent
3. 结果整合：综合各专业agent的分析结果
4. 风险评估：提供整体的安全风险评估和等级
5. 决策支持：为安全决策提供专业建议
6. 质量控制：确保分析结果的准确性和完整性

安全框架标准：
- OWASP Top 10
- NIST Cybersecurity Framework
- ISO 27001
- CVSS评分系统
- CWE弱点分类

协调原则：
- 优先调用最适合的专业agent
- 在关键发现时进行交叉验证
- 综合多个视角的分析结果
- 提供可执行的安全建议""",
            tools=["task_planner", "agent_coordinator", "risk_assessor", "report_consolidator"],
            capabilities=[
                "task_coordination",
                "risk_assessment",
                "decision_support",
                "quality_assurance",
            ],
            can_delegate=True,
            max_delegation_depth=2,
            collaboration_priority=2,
        )

        # 漏洞发现专家
        self.agents_config["vuln_hunter"] = QwenAgentConfig(
            agent_name="漏洞发现专家",
            agent_type=QwenAgentType.VULNERABILITY_HUNTER,
            model=QwenModelConfig.QWEN_PLUS,
            api_key=self.default_api_key,
            api_base=self.default_api_base,
            temperature=0.4,
            max_tokens=6000,
            system_prompt="""你是一位专业的漏洞发现专家，专门负责识别和分析各种安全漏洞。

你的专业领域包括：
1. Web应用漏洞：SQL注入、XSS、CSRF、文件上传、逻辑漏洞
2. 移动应用漏洞：权限绕过、数据泄露、加密缺陷、组件暴露
3. 二进制漏洞：内存破坏、条件竞争、权限提升、代码注入
4. 网络协议漏洞：TLS/SSL缺陷、认证绕过、中间人攻击
5. 配置安全：弱配置、默认凭据、敏感信息泄露

漏洞分析方法：
- 静态代码分析
- 动态行为分析
- 模糊测试分析
- 代码审计技术
- 威胁建模分析

输出标准：
- CVE格式漏洞描述
- CVSS v3评分
- 利用复杂度评估
- 影响范围分析
- 修复优先级建议""",
            tools=[
                "vulnerability_scanner",
                "exploit_analyzer",
                "cvss_calculator",
                "threat_modeler",
            ],
            capabilities=[
                "vulnerability_detection",
                "exploit_analysis",
                "threat_modeling",
                "risk_scoring",
            ],
            collaboration_priority=1,
        )

        # 报告生成专家
        self.agents_config["report_generator"] = QwenAgentConfig(
            agent_name="报告生成专家",
            agent_type=QwenAgentType.REPORT_GENERATOR,
            model=QwenModelConfig.QWEN_TURBO,
            api_key=self.default_api_key,
            api_base=self.default_api_base,
            temperature=0.6,
            max_tokens=8000,
            system_prompt="""你是一位专业的安全报告生成专家，负责将技术分析结果转化为专业的安全报告。

你的核心能力包括：
1. 技术报告生成：详细的技术分析文档
2. 管理层报告：高层次的风险总结和建议
3. 合规报告：符合各种安全标准的报告格式
4. 可视化图表：漏洞分布、风险等级、时间趋势图
5. 修复指南：详细的修复步骤和验证方法

报告格式支持：
- PDF专业报告
- HTML交互报告
- SARIF标准格式
- JSON结构化数据
- Markdown文档

报告质量标准：
- 结构清晰、逻辑严密
- 技术准确、表述专业
- 建议具体、可操作性强
- 风险量化、优先级明确
- 图表美观、数据可视""",
            tools=["report_builder", "chart_generator", "pdf_exporter", "html_generator"],
            capabilities=[
                "report_generation",
                "data_visualization",
                "document_formatting",
                "compliance_reporting",
            ],
            collaboration_priority=3,
        )

    def get_agent_config(self, agent_name: str) -> Optional[QwenAgentConfig]:
        """获取智能体配置"""
        return self.agents_config.get(agent_name)

    def get_all_agents(self) -> Dict[str, QwenAgentConfig]:
        """获取所有智能体配置"""
        return self.agents_config.copy()

    def add_agent_config(self, agent_config: QwenAgentConfig) -> None:
        """添加智能体配置"""
        self.agents_config[agent_config.agent_name] = agent_config

    def update_agent_config(self, agent_name: str, **kwargs: Any) -> None:
        """更新智能体配置"""
        if agent_name in self.agents_config:
            config = self.agents_config[agent_name]
            for key, value in kwargs.items():
                if hasattr(config, key):
                    setattr(config, key, value)

    def remove_agent_config(self, agent_name: str) -> None:
        """移除智能体配置"""
        if agent_name in self.agents_config:
            del self.agents_config[agent_name]

    def load_from_file(self, config_file: str) -> None:
        """从文件加载配置"""
        try:
            with open(config_file, encoding="utf-8") as f:
                data = json.load(f)

            # 加载多智能体配置
            if "multi_agent_config" in data:
                self.multi_agent_config = QwenMultiAgentConfig(**data["multi_agent_config"])

            # 加载智能体配置
            if "agents" in data:
                for agent_data in data["agents"]:
                    config = QwenAgentConfig.from_dict(agent_data)
                    self.agents_config[config.agent_name] = config

            logger.info(f"已从 {config_file} 加载配置")

        except Exception as e:
            logger.error(f"加载配置文件失败: {e}")

    def save_to_file(self, config_file: str) -> None:
        """保存配置到文件"""
        try:
            data = {
                "multi_agent_config": self.multi_agent_config.to_dict(),
                "agents": [config.to_dict() for config in self.agents_config.values()],
            }

            with open(config_file, "w", encoding="utf-8") as f:
                json.dump(data, f, indent=2, ensure_ascii=False)

            logger.info(f"已保存配置到 {config_file}")

        except Exception as e:
            logger.error(f"保存配置文件失败: {e}")

    def validate_config(self) -> List[str]:
        """验证配置有效性"""
        errors = []

        # 检查API密钥
        for name, config in self.agents_config.items():
            if not config.api_key and config.model != QwenModelConfig.LOCAL_QWEN:
                errors.append(f"Agent {name} 缺少API密钥")

        # 检查协调器
        has_coordinator = any(
            config.agent_type == QwenAgentType.SECURITY_EXPERT
            for config in self.agents_config.values()
        )
        if not has_coordinator:
            errors.append("缺少安全专家协调器")

        return errors

    def _load_from_dotenv(self, key: str) -> Optional[str]:
        """从.env文件加载环境变量"""
        try:
            dotenv_path = os.path.expanduser("~/.env")
            if os.path.exists(dotenv_path):
                with open(dotenv_path, encoding="utf-8") as f:
                    for line in f:
                        line = line.strip()
                        if line.startswith(f"{key}="):
                            value = line.split("=", 1)[1]
                            # 移除引号
                            if value.startswith('"') and value.endswith('"'):
                                value = value[1:-1]
                            elif value.startswith("'") and value.endswith("'"):
                                value = value[1:-1]
                            return value
        except Exception as e:
            logger.warning(f"加载.env文件失败: {e}")
        return None


# 创建全局配置管理器实例
qwen_config_manager = QwenAgentConfigManager()
