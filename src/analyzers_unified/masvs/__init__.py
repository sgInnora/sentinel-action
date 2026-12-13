"""
MASVS 2.1 安全检测模块
Innora-Sentinel

包含 OWASP MASVS 2.1 全部8个安全类别:
- MASVS-STORAGE: 数据存储安全
- MASVS-CRYPTO: 加密安全
- MASVS-AUTH: 认证与授权
- MASVS-NETWORK: 网络通信安全
- MASVS-PLATFORM: 平台交互安全
- MASVS-CODE: 代码质量安全
- MASVS-PRIVACY: 隐私保护
- MASVS-RESILIENCE: 抗逆向弹性

附加:
- 供应链安全检测
- Play Integrity API检测
"""

# STORAGE
try:
    from .masvs_storage_analyzer import (
        MASVSStorageAnalyzer,
        StorageCategory,
        StorageFinding,
        StorageRequirement,
    )
except ImportError:
    MASVSStorageAnalyzer = None

# CRYPTO
try:
    from .masvs_crypto_analyzer import (
        CryptoCategory,
        CryptoFinding,
        CryptoRequirement,
        MASVSCryptoAnalyzer,
    )
except ImportError:
    MASVSCryptoAnalyzer = None

# AUTH
try:
    from .masvs_auth_analyzer import AuthCategory, AuthFinding, AuthRequirement, MASVSAuthAnalyzer
except ImportError:
    MASVSAuthAnalyzer = None

# NETWORK
try:
    from .masvs_network_analyzer import (
        MASVSNetworkAnalyzer,
        NetworkCategory,
        NetworkFinding,
        NetworkRequirement,
    )
except ImportError:
    MASVSNetworkAnalyzer = None

# PLATFORM
try:
    from .masvs_platform_analyzer import MASVSPlatformAnalyzer, PlatformCategory
except ImportError:
    MASVSPlatformAnalyzer = None

# CODE
try:
    from .masvs_code_analyzer import CodeCategory, MASVSCodeAnalyzer
except ImportError:
    MASVSCodeAnalyzer = None

# PRIVACY
from .masvs_privacy_analyzer import (
    MASVSPrivacyAnalyzer,
    PrivacyCategory,
    PrivacyFinding,
    PrivacyRequirement,
    PrivacyRiskLevel,
)

# RESILIENCE
from .masvs_resilience_analyzer import (
    BypassDifficulty,
    MASVSResilienceAnalyzer,
    ResilienceCategory,
    ResilienceFinding,
    ResilienceLevel,
    ResilienceRequirement,
)

# SUPPLY CHAIN
from .masvs_supply_chain_analyzer import (
    DependencyInfo,
    LicenseRisk,
    MASVSSupplyChainAnalyzer,
    SupplyChainCategory,
    SupplyChainFinding,
    SupplyChainRequirement,
    SupplyChainRiskLevel,
)

# PLAY INTEGRITY
from .play_integrity_analyzer import (
    BypassRisk,
    BypassTechnique,
    ImplementationQuality,
    IntegrityFeature,
    IntegrityFinding,
    IntegrityVerdict,
    PlayIntegrityAnalysisResult,
    PlayIntegrityAnalyzer,
)


__all__ = [
    # STORAGE (Phase C)
    "MASVSStorageAnalyzer",
    "StorageFinding",
    "StorageRequirement",
    "StorageCategory",
    # CRYPTO (Phase C)
    "MASVSCryptoAnalyzer",
    "CryptoFinding",
    "CryptoRequirement",
    "CryptoCategory",
    # AUTH (Phase C)
    "MASVSAuthAnalyzer",
    "AuthFinding",
    "AuthRequirement",
    "AuthCategory",
    # NETWORK (Phase C)
    "MASVSNetworkAnalyzer",
    "NetworkFinding",
    "NetworkRequirement",
    "NetworkCategory",
    # PLATFORM (Phase C)
    "MASVSPlatformAnalyzer",
    "PlatformCategory",
    # CODE (Phase C)
    "MASVSCodeAnalyzer",
    "CodeCategory",
    # PRIVACY
    "MASVSPrivacyAnalyzer",
    "PrivacyFinding",
    "PrivacyRequirement",
    "PrivacyRiskLevel",
    "PrivacyCategory",
    # RESILIENCE
    "MASVSResilienceAnalyzer",
    "ResilienceFinding",
    "ResilienceRequirement",
    "ResilienceLevel",
    "ResilienceCategory",
    "BypassDifficulty",
    # SUPPLY CHAIN
    "MASVSSupplyChainAnalyzer",
    "SupplyChainFinding",
    "SupplyChainRequirement",
    "SupplyChainRiskLevel",
    "SupplyChainCategory",
    "DependencyInfo",
    "LicenseRisk",
    # PLAY INTEGRITY
    "PlayIntegrityAnalyzer",
    "PlayIntegrityAnalysisResult",
    "IntegrityFinding",
    "IntegrityVerdict",
    "IntegrityFeature",
    "ImplementationQuality",
    "BypassRisk",
    "BypassTechnique",
]
