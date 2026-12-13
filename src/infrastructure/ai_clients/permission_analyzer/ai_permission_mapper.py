#!/usr/bin/env python3

"""
AI权限映射器 (MobSF 2025特性)
使用多智能体AI系统生成更准确的Android权限描述和风险评估
"""

import hashlib
import json
import logging
from datetime import datetime, timedelta
from pathlib import Path
from typing import Any, Dict, List, Optional


logger = logging.getLogger(__name__)


class AIPermissionMapper:
    """AI驱动的权限分析器"""

    # Android危险权限分类
    PERMISSION_GROUPS = {
        "CALENDAR": ["android.permission.READ_CALENDAR", "android.permission.WRITE_CALENDAR"],
        "CAMERA": ["android.permission.CAMERA"],
        "CONTACTS": [
            "android.permission.READ_CONTACTS",
            "android.permission.WRITE_CONTACTS",
            "android.permission.GET_ACCOUNTS",
        ],
        "LOCATION": [
            "android.permission.ACCESS_FINE_LOCATION",
            "android.permission.ACCESS_COARSE_LOCATION",
            "android.permission.ACCESS_BACKGROUND_LOCATION",
        ],
        "MICROPHONE": ["android.permission.RECORD_AUDIO"],
        "PHONE": [
            "android.permission.READ_PHONE_STATE",
            "android.permission.READ_PHONE_NUMBERS",
            "android.permission.CALL_PHONE",
            "android.permission.READ_CALL_LOG",
            "android.permission.WRITE_CALL_LOG",
            "android.permission.ADD_VOICEMAIL",
            "android.permission.USE_SIP",
            "android.permission.PROCESS_OUTGOING_CALLS",
            "android.permission.ANSWER_PHONE_CALLS",
        ],
        "SENSORS": ["android.permission.BODY_SENSORS"],
        "SMS": [
            "android.permission.SEND_SMS",
            "android.permission.RECEIVE_SMS",
            "android.permission.READ_SMS",
            "android.permission.RECEIVE_WAP_PUSH",
            "android.permission.RECEIVE_MMS",
        ],
        "STORAGE": [
            "android.permission.READ_EXTERNAL_STORAGE",
            "android.permission.WRITE_EXTERNAL_STORAGE",
            "android.permission.ACCESS_MEDIA_LOCATION",
        ],
    }

    # 权限风险评分
    PERMISSION_RISK_SCORES = {
        # 高风险权限 (8-10分)
        "android.permission.READ_SMS": 9,
        "android.permission.SEND_SMS": 9,
        "android.permission.RECEIVE_SMS": 8,
        "android.permission.READ_CALL_LOG": 9,
        "android.permission.WRITE_CALL_LOG": 9,
        "android.permission.PROCESS_OUTGOING_CALLS": 8,
        "android.permission.RECORD_AUDIO": 8,
        "android.permission.CAMERA": 7,
        "android.permission.ACCESS_FINE_LOCATION": 8,
        "android.permission.ACCESS_BACKGROUND_LOCATION": 10,
        "android.permission.READ_CONTACTS": 8,
        "android.permission.WRITE_CONTACTS": 8,
        "android.permission.READ_CALENDAR": 7,
        "android.permission.WRITE_CALENDAR": 7,
        "android.permission.GET_ACCOUNTS": 8,
        # 中风险权限 (4-7分)
        "android.permission.READ_PHONE_STATE": 6,
        "android.permission.CALL_PHONE": 6,
        "android.permission.ACCESS_COARSE_LOCATION": 5,
        "android.permission.READ_EXTERNAL_STORAGE": 5,
        "android.permission.WRITE_EXTERNAL_STORAGE": 6,
        "android.permission.BODY_SENSORS": 6,
        # 低风险权限 (1-3分)
        "android.permission.INTERNET": 3,
        "android.permission.ACCESS_NETWORK_STATE": 1,
        "android.permission.ACCESS_WIFI_STATE": 2,
        "android.permission.BLUETOOTH": 2,
        "android.permission.BLUETOOTH_ADMIN": 3,
        "android.permission.VIBRATE": 1,
        "android.permission.WAKE_LOCK": 2,
        "android.permission.RECEIVE_BOOT_COMPLETED": 2,
    }

    def __init__(self, cache_dir: Optional[Path] = None) -> None:
        """
        初始化AI权限映射器

        Args:
            cache_dir: 缓存目录，用于存储AI生成的权限描述
        """
        self.cache_dir = cache_dir or Path.home() / ".innora_cache" / "permissions"
        self.cache_dir.mkdir(parents=True, exist_ok=True)
        self.ai_agents = self._init_ai_agents()
        self._load_cache()

    def _init_ai_agents(self) -> Dict[str, Any]:
        """初始化AI智能体"""
        try:
            # 加载2025年多智能体配置
            config_path = (
                Path(__file__).parent.parent.parent.parent / "config" / "multi_agent_ai_2025.json"
            )
            if config_path.exists():
                with open(config_path, encoding="utf-8") as f:
                    config = json.load(f)
                    return config.get("multi_agent_system", {}).get("agents", {})

        except Exception as e:
            logger.warning(f"加载AI配置失败: {e}")

        return {}

    def _load_cache(self) -> None:
        """加载缓存的权限描述"""
        self.permission_cache = {}
        cache_file = self.cache_dir / "permission_descriptions.json"

        if cache_file.exists():
            try:
                with open(cache_file, encoding="utf-8") as f:
                    self.permission_cache = json.load(f)
            except Exception as e:
                logger.error(f"加载权限缓存失败: {e}")

    def _save_cache(self) -> None:
        """保存权限描述到缓存"""
        cache_file = self.cache_dir / "permission_descriptions.json"

        try:
            with open(cache_file, "w", encoding="utf-8") as f:
                json.dump(self.permission_cache, f, ensure_ascii=False, indent=2)
        except Exception as e:
            logger.error(f"保存权限缓存失败: {e}")

    def analyze_permissions(
        self, permissions: List[str], app_context: Optional[Dict[str, Any]] = None
    ) -> Dict[str, Any]:
        """
        分析权限列表，生成智能描述和风险评估

        Args:
            permissions: 权限列表
            app_context: 应用上下文信息（包名、类型等）

        Returns:
            分析结果
        """
        result = {
            "total_permissions": len(permissions),
            "risk_score": 0,
            "risk_level": "low",
            "permission_groups": {},
            "dangerous_permissions": [],
            "permission_details": {},
            "ai_insights": {},
            "recommendations": [],
        }

        # 分析每个权限
        for permission in permissions:
            perm_info = self._analyze_single_permission(permission, app_context)
            result["permission_details"][permission] = perm_info

            # 累计风险分数
            result["risk_score"] += perm_info.get("risk_score", 0)

            # 归类权限组
            group = self._get_permission_group(permission)
            if group:
                if group not in result["permission_groups"]:
                    result["permission_groups"][group] = []
                result["permission_groups"][group].append(permission)

            # 标记危险权限
            if perm_info.get("risk_score", 0) >= 7:
                result["dangerous_permissions"].append(
                    {
                        "permission": permission,
                        "risk_score": perm_info["risk_score"],
                        "reason": perm_info.get("ai_description", ""),
                    }
                )

        # 计算风险级别
        avg_risk = result["risk_score"] / len(permissions) if permissions else 0
        result["risk_level"] = self._calculate_risk_level(
            avg_risk, len(result["dangerous_permissions"])
        )

        # 生成AI洞察
        result["ai_insights"] = self._generate_ai_insights(result, app_context)

        # 生成建议
        result["recommendations"] = self._generate_recommendations(result)

        return result

    def _analyze_single_permission(
        self, permission: str, app_context: Optional[Dict[str, Any]] = None
    ) -> Dict[str, Any]:
        """分析单个权限"""
        # 检查缓存
        cache_key = self._get_cache_key(permission, app_context)
        if cache_key in self.permission_cache:
            cached = self.permission_cache[cache_key]
            # 检查缓存是否过期（30天）
            if datetime.fromisoformat(cached["timestamp"]) > datetime.now() - timedelta(days=30):
                return cached["data"]

        # 基础信息
        info = {
            "permission": permission,
            "risk_score": self.PERMISSION_RISK_SCORES.get(permission, 3),
            "group": self._get_permission_group(permission),
            "is_dangerous": permission
            in [p for group in self.PERMISSION_GROUPS.values() for p in group],
        }

        # 生成AI描述（这里模拟AI生成，实际应调用AI服务）
        info["ai_description"] = self._generate_permission_description(permission, app_context)
        info["potential_risks"] = self._identify_potential_risks(permission)
        info["legitimate_uses"] = self._identify_legitimate_uses(permission)

        # 缓存结果
        self.permission_cache[cache_key] = {"timestamp": datetime.now().isoformat(), "data": info}
        self._save_cache()

        return info

    def _get_cache_key(self, permission: str, app_context: Optional[Dict[str, Any]] = None) -> str:
        """生成缓存键"""
        context_str = json.dumps(app_context or {}, sort_keys=True)
        return hashlib.md5(f"{permission}:{context_str}".encode()).hexdigest()  # nosec B324

    def _get_permission_group(self, permission: str) -> Optional[str]:
        """获取权限所属组"""
        for group, perms in self.PERMISSION_GROUPS.items():
            if permission in perms:
                return group
        return None

    def _generate_permission_description(
        self, permission: str, app_context: Optional[Dict[str, Any]] = None
    ) -> str:
        """生成权限的AI描述"""
        # 基础描述模板
        descriptions = {
            "android.permission.READ_SMS": "允许应用读取您的短信内容，包括发送者、接收时间和消息内容。恶意应用可能窃取验证码或隐私信息。",
            "android.permission.CAMERA": "允许应用使用相机拍照和录像。恶意应用可能在您不知情的情况下偷拍。",
            "android.permission.ACCESS_FINE_LOCATION": "允许应用获取您的精确位置（GPS级别）。可能被用于跟踪您的行踪。",
            "android.permission.RECORD_AUDIO": "允许应用录音。恶意应用可能窃听您的对话或环境声音。",
            "android.permission.READ_CONTACTS": "允许应用读取您的通讯录。恶意应用可能窃取联系人信息用于垃圾营销。",
            "android.permission.INTERNET": "允许应用访问网络。这是大多数应用的基本需求，但也可能被用于上传隐私数据。",
        }

        # 获取基础描述
        base_desc = descriptions.get(permission, f"允许应用使用{permission.split('.')[-1]}权限。")

        # 根据应用上下文增强描述
        if app_context:
            app_type = app_context.get("app_type", "")
            if app_type == "game" and permission == "android.permission.READ_CONTACTS":
                base_desc += " 游戏应用通常不需要访问通讯录，这可能是不必要的权限请求。"
            elif app_type == "social" and permission in [
                "android.permission.CAMERA",
                "android.permission.RECORD_AUDIO",
            ]:
                base_desc += " 社交应用使用相机/麦克风是合理的，用于分享照片、视频通话等功能。"

        return base_desc

    def _identify_potential_risks(self, permission: str) -> List[str]:
        """识别权限的潜在风险"""
        risks = {
            "android.permission.READ_SMS": [
                "窃取短信验证码",
                "读取银行交易信息",
                "获取隐私对话内容",
            ],
            "android.permission.ACCESS_FINE_LOCATION": [
                "实时跟踪用户位置",
                "分析用户行为模式",
                "泄露家庭/工作地址",
            ],
            "android.permission.CAMERA": ["未经授权拍照", "偷拍用户隐私", "扫描敏感文档"],
            "android.permission.RECORD_AUDIO": ["窃听私人对话", "录制会议内容", "环境声音分析"],
        }

        return risks.get(permission, ["可能泄露用户隐私数据"])

    def _identify_legitimate_uses(self, permission: str) -> List[str]:
        """识别权限的合法用途"""
        uses = {
            "android.permission.READ_SMS": ["自动填充验证码", "短信备份功能", "垃圾短信过滤"],
            "android.permission.ACCESS_FINE_LOCATION": ["地图导航", "天气服务", "附近商家推荐"],
            "android.permission.CAMERA": ["拍照功能", "扫描二维码", "视频通话"],
            "android.permission.RECORD_AUDIO": ["语音消息", "语音搜索", "通话录音"],
        }

        return uses.get(permission, ["应用核心功能需要"])

    def _calculate_risk_level(self, avg_risk: float, dangerous_count: int) -> str:
        """计算总体风险级别"""
        if avg_risk >= 8 or dangerous_count >= 5:
            return "critical"
        if avg_risk >= 6 or dangerous_count >= 3:
            return "high"
        if avg_risk >= 4 or dangerous_count >= 1:
            return "medium"
        return "low"

    def _generate_ai_insights(
        self, analysis_result: Dict[str, Any], app_context: Optional[Dict[str, Any]] = None
    ) -> Dict[str, Any]:
        """生成AI洞察"""
        insights = {
            "permission_combinations": [],
            "privacy_concerns": [],
            "security_recommendations": [],
        }

        # 检查危险的权限组合
        groups = analysis_result["permission_groups"]

        # 位置+联系人组合
        if "LOCATION" in groups and "CONTACTS" in groups:
            insights["permission_combinations"].append(
                {
                    "combination": "位置+通讯录",
                    "risk": "high",
                    "description": "应用可以将您的位置信息与联系人关联，可能用于社交图谱分析",
                }
            )

        # 相机+麦克风+网络组合
        if (
            "CAMERA" in groups
            and "MICROPHONE" in groups
            and any("INTERNET" in p for p in analysis_result["permission_details"])
        ):
            insights["permission_combinations"].append(
                {
                    "combination": "相机+麦克风+网络",
                    "risk": "critical",
                    "description": "应用具备完整的音视频监控能力，请确保这是可信任的应用",
                }
            )

        # 短信+网络组合
        if "SMS" in groups and any("INTERNET" in p for p in analysis_result["permission_details"]):
            insights["permission_combinations"].append(
                {
                    "combination": "短信+网络",
                    "risk": "high",
                    "description": "应用可以读取并上传您的短信内容，包括验证码",
                }
            )

        # 隐私关注点
        if analysis_result["dangerous_permissions"]:
            insights["privacy_concerns"].append(
                {
                    "concern": "高风险权限",
                    "count": len(analysis_result["dangerous_permissions"]),
                    "impact": "应用请求了多个可能侵犯隐私的敏感权限",
                }
            )

        # 安全建议
        if analysis_result["risk_level"] in ["high", "critical"]:
            insights["security_recommendations"].extend(
                [
                    "仔细审查应用是否真的需要所有请求的权限",
                    "考虑在设置中手动禁用不必要的权限",
                    "定期检查应用的权限使用情况",
                ]
            )

        return insights

    def _generate_recommendations(self, analysis_result: Dict[str, Any]) -> List[Dict[str, str]]:
        """生成安全建议"""
        recommendations = []

        # 基于风险级别的建议
        if analysis_result["risk_level"] == "critical":
            recommendations.append(
                {
                    "priority": "high",
                    "action": "立即审查",
                    "description": "该应用请求了大量高风险权限，建议仔细审查其必要性",
                }
            )

        # 基于特定权限的建议
        for perm in analysis_result["dangerous_permissions"]:
            if perm["risk_score"] >= 9:
                recommendations.append(
                    {
                        "priority": "high",
                        "action": f"限制{perm['permission']}权限",
                        "description": "考虑禁用或限制该权限，除非应用核心功能确实需要",
                    }
                )

        # 权限组合建议
        insights = analysis_result.get("ai_insights", {})
        for combo in insights.get("permission_combinations", []):
            if combo["risk"] in ["high", "critical"]:
                recommendations.append(
                    {
                        "priority": "medium",
                        "action": f"审查{combo['combination']}组合",
                        "description": combo["description"],
                    }
                )

        return recommendations

    def generate_report(self, analysis_result: Dict[str, Any]) -> str:
        """生成权限分析报告"""
        report = ["=== AI权限分析报告 (MobSF 2025) ===\n"]

        # 概览
        report.append(f"总权限数: {analysis_result['total_permissions']}")
        report.append(f"风险评分: {analysis_result['risk_score']:.1f}")
        report.append(f"风险级别: {analysis_result['risk_level'].upper()}\n")

        # 危险权限
        if analysis_result["dangerous_permissions"]:
            report.append("⚠️  危险权限:")
            for perm in analysis_result["dangerous_permissions"]:
                report.append(f"  - {perm['permission']} (风险分: {perm['risk_score']})")
                report.append(f"    {perm['reason']}\n")

        # AI洞察
        insights = analysis_result.get("ai_insights", {})
        if insights.get("permission_combinations"):
            report.append("🔍 权限组合分析:")
            for combo in insights["permission_combinations"]:
                report.append(f"  - {combo['combination']} [{combo['risk'].upper()}]")
                report.append(f"    {combo['description']}\n")

        # 建议
        if analysis_result.get("recommendations"):
            report.append("💡 安全建议:")
            for rec in analysis_result["recommendations"]:
                report.append(f"  [{rec['priority'].upper()}] {rec['action']}")
                report.append(f"    {rec['description']}\n")

        return "\n".join(report)


# 便捷函数
def analyze_app_permissions(
    permissions: List[str], app_info: Optional[Dict[str, Any]] = None
) -> Dict[str, Any]:
    """
    分析应用权限的便捷函数

    Args:
        permissions: 权限列表
        app_info: 应用信息

    Returns:
        分析结果
    """
    mapper = AIPermissionMapper()
    return mapper.analyze_permissions(permissions, app_info)
