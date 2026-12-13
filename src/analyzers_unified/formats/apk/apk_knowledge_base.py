#!/usr/bin/env python3

"""
APK Analysis Knowledge Base - APK分析知识库

建立分析过的APP知识库，支持：
1. 结构化存储分析结果
2. 知识图谱构建
3. 相似APP推荐
4. AI自动选择破解方案

作者: Planning Engine v4.1
日期: 2026-02-18
版本: 1.0-beta
"""

import hashlib
import json
import logging
from dataclasses import asdict, dataclass, field
from datetime import datetime
from enum import Enum
from pathlib import Path
from typing import Any, Dict, List, Optional, Set


logger = logging.getLogger("sentinel.knowledge_base")


class AppCategory(Enum):
    """APP分类"""

    SOCIAL = "social"  # 社交
    FINANCE = "finance"  # 金融/银行
    PAYMENT = "payment"  # 支付/钱包
    E_COMMERCE = "e_commerce"  # 电商
    GAME = "game"  # 游戏
    UTILITY = "utility"  # 工具
    ENTERPRISE = "enterprise"  # 企业
    MEDIA = "media"  # 媒体
    EDUCATION = "education"  # 教育
    UNKNOWN = "unknown"


class PackerFamily(Enum):
    """壳家族"""

    TENCENT = "tencent"
    AIJIAMI = "aijiami"
    BANGBANG = "bangbang"
    QIHOO = "qihoo"
    VVM = "vvm"
    DEXGUARD = "dexguard"
    NONE = "none"
    UNKNOWN = "unknown"


@dataclass
class APPKnowledge:
    """APP知识条目"""

    # 基础信息
    app_name: str
    package_name: str
    version: str
    md5: str

    # 分类
    category: str = "unknown"
    sub_category: str = ""

    # 壳信息
    packer_type: str = "unknown"
    packer_version: Optional[str] = None
    protection_level: str = "none"

    # 技术特征
    has_native_libs: bool = False
    native_count: int = 0
    dex_count: int = 0
    multiDex: bool = False

    # 加密特征
    encryption_type: str = "none"
    ssl_pinning: bool = False
    certificate_pinning: bool = False

    # 风控特征
    has_risk_control: bool = False
    risk_control_type: str = ""

    # 分析信息
    analysis_date: str = ""
    difficulty: int = 1
    successful_decrypted: bool = False

    # 破解方法
    bypass_methods: List[str] = field(default_factory=list)
    tools_used: List[str] = field(default_factory=list)
    notes: str = ""

    # 标签
    tags: List[str] = field(default_factory=list)

    def get_hash(self) -> str:
        """获取唯一标识"""
        key = f"{self.package_name}:{self.version}:{self.md5}"
        return hashlib.md5(key.encode()).hexdigest()[:16]  # nosec B324


@dataclass
class AttackPattern:
    """攻击模式"""

    pattern_id: str
    pattern_name: str
    packer_family: str
    target_category: List[str]

    # 特征
    indicators: List[str]

    # 建议的攻击步骤
    recommended_steps: List[str]

    # 成功率
    success_rate: float = 0.0

    # 工具要求
    required_tools: List[str] = field(default_factory=list)


class APKKnowledgeBase:
    """
    APK分析知识库
    """

    def __init__(self, base_path: str = "data/knowledge_base") -> None:
        self.base_path = Path(base_path)
        self.base_path.mkdir(parents=True, exist_ok=True)

        # 文件路径
        self.apps_file = self.base_path / "apps.json"
        self.patterns_file = self.base_path / "patterns.json"
        self.graph_file = self.base_path / "knowledge_graph.json"

        # 加载数据
        self.apps: Dict[str, APPKnowledge] = {}
        self.patterns: Dict[str, AttackPattern] = {}
        self.graph: Dict[str, List[str]] = {}  # 图结构: app_id -> [related_ids]

        self._load_data()

    def _load_data(self) -> None:
        """加载数据"""
        if self.apps_file.exists():
            with open(self.apps_file, encoding="utf-8") as f:
                data = json.load(f)
                for k, v in data.items():
                    self.apps[k] = APKKnowledge(**v)

        if self.patterns_file.exists():
            with open(self.patterns_file, encoding="utf-8") as f:
                data = json.load(f)
                for k, v in data.items():
                    self.patterns[k] = AttackPattern(**v)

        if self.graph_file.exists():
            with open(self.graph_file, encoding="utf-8") as f:
                self.graph = json.load(f)

        logger.info(f"Loaded {len(self.apps)} apps, {len(self.patterns)} patterns")

    def _save_data(self) -> None:
        """保存数据"""
        # 保存APP
        apps_dict = {k: asdict(v) for k, v in self.apps.items()}
        with open(self.apps_file, "w", encoding="utf-8") as f:
            json.dump(apps_dict, f, ensure_ascii=False, indent=2)

        # 保存模式
        patterns_dict = {k: asdict(v) for k, v in self.patterns.items()}
        with open(self.patterns_file, "w", encoding="utf-8") as f:
            json.dump(patterns_dict, f, ensure_ascii=False, indent=2)

        # 保存图
        with open(self.graph_file, "w", encoding="utf-8") as f:
            json.dump(self.graph, f, ensure_ascii=False, indent=2)

    def add_app(self, knowledge: APPKnowledge) -> str:
        """
        添加APP知识

        Returns:
            app_id
        """
        app_id = knowledge.get_hash()

        # 添加到知识库
        self.apps[app_id] = knowledge

        # 更新图结构 - 基于相似性连接
        self._update_graph(app_id, knowledge)

        # 保存
        self._save_data()

        logger.info(f"Added app: {knowledge.app_name} ({app_id})")
        return app_id

    def _update_graph(self, app_id: str, knowledge: APPKnowledge) -> None:
        """更新知识图谱"""
        # 找到相似的APP并连接
        similar_apps = self._find_similar(knowledge, limit=5)

        # 创建连接
        connections = [app_id]
        for similar_id, score in similar_apps:
            if similar_id != app_id:
                connections.append(similar_id)

        self.graph[app_id] = connections

    def _find_similar(self, knowledge: APPKnowledge, limit: int = 5) -> List[tuple]:
        """找到相似的APP"""
        scores = []

        for app_id, app in self.apps.items():
            score = 0.0

            # 相同包名家族
            if self._same_app_family(knowledge.package_name, app.package_name):
                score += 0.5

            # 相同壳类型
            if knowledge.packer_type == app.packer_type:
                score += 0.3

            # 相同分类
            if knowledge.category == app.category:
                score += 0.1

            # 相同加密类型
            if knowledge.encryption_type == app.encryption_type:
                score += 0.1

            if score > 0:
                scores.append((app_id, score))

        # 排序并返回top N
        scores.sort(key=lambda x: x[1], reverse=True)
        return scores[:limit]

    def _same_app_family(self, pkg1: str, pkg2: str) -> bool:
        """判断是否同一APP家族"""
        # 微信系
        tencent_apps = ["com.tencent.mm", "com.tencent.qq", "com.tencent.tim"]
        if pkg1.split(".")[-1] == pkg2.split(".")[-1]:
            return True
        return False

    def search_by_packer(self, packer_type: str) -> List[APPKnowledge]:
        """按壳类型搜索"""
        return [app for app in self.apps.values() if packer_type.lower() in app.packer_type.lower()]

    def search_by_category(self, category: str) -> List[APPKnowledge]:
        """按分类搜索"""
        return [app for app in self.apps.values() if app.category == category]

    def search_by_package(self, package_pattern: str) -> List[APPKnowledge]:
        """按包名搜索"""
        return [app for app in self.apps.values() if package_pattern in app.package_name]

    def get_recommendations(
        self, package_name: str, version: str, packer_type: str, category: str
    ) -> Dict[str, Any]:
        """
        获取攻击建议

        基于知识库中的相似APP，推荐攻击方法
        """
        # 1. 查找完全匹配
        for app in self.apps.values():
            if app.package_name == package_name and app.version == version:
                return {
                    "type": "exact_match",
                    "app": asdict(app),
                    "confidence": 1.0,
                    "suggestions": app.bypass_methods,
                }

        # 2. 查找相似APP
        similar = []
        for app in self.apps.items():
            score = 0
            if packer_type == app.packer_type:
                score += 0.4
            if category == app.category:
                score += 0.2
            if score > 0:
                similar.append((app, score))

        similar.sort(key=lambda x: x[1], reverse=True)

        if similar:
            best_match = similar[0][0]
            return {
                "type": "similar_match",
                "similar_app": best_match.app_name,
                "confidence": similar[0][1],
                "packer": best_match.packer_type,
                "suggestions": best_match.bypass_methods,
                "tools": best_match.tools_used,
                "difficulty": best_match.difficulty,
                "notes": best_match.notes,
            }

        # 3. 无匹配，返回基于壳类型的默认建议
        return {
            "type": "new_app",
            "packer_type": packer_type,
            "category": category,
            "suggestions": self._get_default_suggestions(packer_type),
        }

    def _get_default_suggestions(self, packer_type: str) -> List[str]:
        """获取默认建议"""
        suggestions = {
            "tencent_private": [
                "1. 尝试frida自动化脱壳",
                "2. 使用内存dump",
                "3. 考虑降级到旧版本分析",
            ],
            "aijiami": [
                "1. 使用ijiami脱壳工具",
                "2. Hook libjiagu.so",
            ],
            "bangbang": [
                "1. 使用bangbang脱壳工具",
                "2. Hook SecShell",
            ],
            "qihoo_360": [
                "1. 使用360官方脱壳工具",
                "2. Hook lib360jiagu.so",
            ],
            "vvm": [
                "1. 虚拟化保护，需要深度分析",
                "2. 可能需要定制ROM",
            ],
            "none": [
                "1. 直接使用jadx/jadx-gui反编译",
            ],
        }
        return suggestions.get(packer_type, ["需要手动分析"])

    def get_statistics(self) -> Dict[str, Any]:
        """获取统计信息"""
        stats = {
            "total_apps": len(self.apps),
            "by_category": {},
            "by_packer": {},
            "avg_difficulty": 0,
            "success_rate": 0,
        }

        # 按分类统计
        for app in self.apps.values():
            cat = app.category
            stats["by_category"][cat] = stats["by_category"].get(cat, 0) + 1

            packer = app.packer_type
            stats["by_packer"][packer] = stats["by_packer"].get(packer, 0) + 1

        # 平均难度
        if self.apps:
            total_difficulty = sum(a.difficulty for a in self.apps.values())
            stats["avg_difficulty"] = total_difficulty / len(self.apps)

        # 成功率
        decrypted = sum(1 for a in self.apps.values() if a.successful_decrypted)
        if self.apps:
            stats["success_rate"] = decrypted / len(self.apps)

        return stats


# 便捷函数
def add_to_knowledge_base(
    app_name: str,
    package_name: str,
    version: str,
    md5: str,
    packer_type: str,
    category: str = "unknown",
    bypass_methods: List[str] = None,
    tools_used: List[str] = None,
    successful: bool = True,
    difficulty: int = 5,
) -> str:
    """添加到知识库"""
    kb = APKKnowledgeBase()

    knowledge = APKKnowledge(
        app_name=app_name,
        package_name=package_name,
        version=version,
        md5=md5,
        category=category,
        packer_type=packer_type,
        analysis_date=datetime.now().isoformat(),
        bypass_methods=bypass_methods or [],
        tools_used=tools_used or [],
        successful_decrypted=successful,
        difficulty=difficulty,
    )

    return kb.add_app(knowledge)


def get_attack_recommendations(
    package_name: str, version: str, packer_type: str, category: str = "unknown"
) -> Dict[str, Any]:
    """获取攻击建议"""
    kb = APKKnowledgeBase()
    return kb.get_recommendations(package_name, version, packer_type, category)


if __name__ == "__main__":
    # 示例：添加APP到知识库
    add_to_knowledge_base(
        app_name="微信",
        package_name="com.tencent.mm",
        version="8.0.62",
        md5="abc123def456",
        packer_type="tencent_private",
        category="social",
        bypass_methods=["frida脱壳", "内存dump"],
        tools_used=["frida", "frida-auxlib"],
        successful=True,
        difficulty=9,
    )

    # 示例：获取建议
    recommendations = get_attack_recommendations(
        package_name="com.tencent.qq",
        version="8.0.0",
        packer_type="tencent_private",
        category="social",
    )

    print(json.dumps(recommendations, indent=2, ensure_ascii=False))

    # 统计
    kb = APKKnowledgeBase()
    print(json.dumps(kb.get_statistics(), indent=2, ensure_ascii=False))
