#!/usr/bin/env python3

"""
OWASP MASVS 规则集成
=====================

完整集成OWASP Mobile Application Security Verification Standard (MASVS) 2.0
包含L1、L2和R级别的全部安全要求
"""

import logging
from dataclasses import dataclass, field
from enum import Enum
from typing import Any, Dict, List, Optional


logger = logging.getLogger(__name__)


class MASVSLevel(Enum):
    """MASVS验证级别"""

    L1 = "L1"  # 标准安全级别
    L2 = "L2"  # 深度防御级别
    R = "R"  # 抵御能力级别


class MASVSCategory(Enum):
    """MASVS类别"""

    STORAGE = "storage"  # V1: 数据存储和隐私
    CRYPTO = "crypto"  # V2: 密码学
    AUTH = "auth"  # V3: 身份验证和会话管理
    NETWORK = "network"  # V4: 网络通信
    PLATFORM = "platform"  # V5: 平台交互
    CODE = "code"  # V6: 代码质量和构建设置
    RESILIENCE = "resilience"  # V7: 抵御能力


@dataclass
class MASVSRequirement:
    """MASVS要求定义"""

    id: str  # 要求ID (如 storage-1)
    category: MASVSCategory  # 所属类别
    level: List[MASVSLevel]  # 适用级别
    title: str  # 要求标题
    description: str  # 详细描述
    verification_rules: List[str]  # 验证规则ID列表
    implementation_notes: str  # 实施说明
    references: List[str] = field(default_factory=list)  # 参考链接
    metadata: Dict[str, Any] = field(default_factory=dict)
