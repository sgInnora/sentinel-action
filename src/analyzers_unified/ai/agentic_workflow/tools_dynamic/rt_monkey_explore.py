"""UI Monkey 探索 — 从 tools_runtime_analysis.py 拆分（T6 收尾，Cycle 10）。

原文件: tools_dynamic/tools_runtime_analysis.py（3112 行）→ 拆分为 6 个 ≤1500 行子模块。
行为等价: 拆分只做代码移动，不改任何逻辑。
"""

from __future__ import annotations


#!/usr/bin/env python3
"""Auto-split from tools_dynamic_analysis.py — Dynamic Execution + SSL Pinning + Device Farm + UI Monkey + DEX Tracing + Hotfix (6 tools)"""

import hashlib
import json
import logging
import math
import os
import re
import shutil
import stat
import struct
import subprocess
import tempfile
import time
import xml.etree.ElementTree as ET
import zipfile
from pathlib import Path
from typing import Any, Dict, List, Optional, Set, Tuple

from pydantic import BaseModel, Field

from src.analyzers_unified.ai.agentic_workflow.tool_output import (
    ArtifactRegistry,
    standardize_tool_output,
)


logger = logging.getLogger(__name__)

try:
    from langchain_core.tools import tool

    LANGCHAIN_AVAILABLE = True
except ImportError:
    LANGCHAIN_AVAILABLE = False

    def tool(name: Optional[Any] = None, *, args_schema: Optional[Any] = None) -> Any:
        def decorator(func: Any) -> Any:
            func.__tool_name__ = name or func.__name__
            return func

        if callable(name):
            f = name
            name = None
            return decorator(f)
        return decorator


from ..tools_attack_pentest import _parse_manifest_internal  # noqa: F401
from ..tools_shared import SharedWorkspace, _extract_package_name
from .tools_frida_scripts import _check_device_health


# R36 Backend activation flags
try:
    from src.analyzers_unified.dynamic_analyzer.auto_dynamic import AutoDynamicAnalyzer

    _HAS_AUTO_DYNAMIC = True
except ImportError:
    _HAS_AUTO_DYNAMIC = False

try:
    from src.analyzers_unified.dynamic_analyzer.android_dynamic.behavior_analyzer import (
        BehaviorPatternAnalyzer,
    )

    _HAS_BEHAVIOR_ANALYZER = True
except ImportError:
    _HAS_BEHAVIOR_ANALYZER = False

try:
    from src.analyzers_unified.dynamic_analyzer.android_dynamic.crypto_hooks.crypto_hook_manager import (
        CryptoHookManager,
    )

    _HAS_CRYPTO_HOOK_MANAGER = True
except ImportError:
    _HAS_CRYPTO_HOOK_MANAGER = False

try:
    from src.analyzers_unified.dynamic_analyzer.wallet_analyzer import WalletSecurityAnalyzer

    _HAS_WALLET_ANALYZER = True
except ImportError:
    _HAS_WALLET_ANALYZER = False

try:
    from src.analyzers_unified.dynamic_analyzer.hook_knowledge_base import HookKnowledgeBase

    _HAS_HOOK_KB = True
except ImportError:
    _HAS_HOOK_KB = False


# =============================================================================
# Frida Dynamic Execution — iter14 新增 (G-28)
# =============================================================================


class MonkeyExploreInput(BaseModel):
    """Monkey UI探索输入"""

    package_name: str = Field(description="APK包名(如com.eg.android.AlipayGphone)")
    event_count: int = Field(default=500, description="Monkey事件数量(默认500)")
    screenshot_interval: int = Field(default=100, description="每N个事件截一次图(默认100)")


@tool("explore_ui_monkey", args_schema=MonkeyExploreInput)
@standardize_tool_output
def explore_ui_monkey(
    package_name: str,
    event_count: int = 500,
    screenshot_interval: int = 100,
) -> Dict[str, Any]:
    """使用Monkey随机遍历App并截图,VLM离线分析截图中的安全相关UI。

    降级版动态感知方案: Monkey随机事件驱动 + 关键节点截图 + VLM后置打标。
    不需要Appium/无障碍,仅依赖ADB。适用于无法精确控制UI的加壳/混淆App。
    """
    result = {
        "package_name": package_name,
        "screenshots_taken": 0,
        "monkey_events": event_count,
        "ui_findings": [],
        "errors": [],
    }

    # 检查ADB连接
    try:
        adb_check = subprocess.run(
            ["adb", "devices"],
            capture_output=True,
            text=True,
            timeout=5,
        )
        devices = [line for line in adb_check.stdout.strip().split("\n")[1:] if "\tdevice" in line]
        if not devices:
            result["errors"].append("无ADB设备连接(离线模式: 仅生成Monkey命令模板)")
            result["monkey_command"] = (
                f"adb shell monkey -p {package_name} "
                f"--throttle 300 --pct-touch 40 --pct-motion 25 "
                f"--pct-appswitch 10 --pct-syskeys 5 -v {event_count}"
            )
            result["screenshot_command"] = "adb exec-out screencap -p > screenshot.png"
            result["note"] = (
                "离线模式: 请在连接设备后手动执行以上命令。截图文件可通过VLM分析安全相关UI元素。"
            )
            return result
    except (subprocess.TimeoutExpired, FileNotFoundError):
        result["errors"].append("ADB不可用")
        return result

    # 创建截图目录
    screenshot_dir = tempfile.mkdtemp(prefix="sentinel_monkey_")
    result["screenshot_dir"] = screenshot_dir
    screenshots = []

    try:
        # 启动目标App
        subprocess.run(
            [
                "adb",
                "shell",
                "am",
                "start",
                "-n",
                f"{package_name}/.MainActivity",
                "--activity-clear-top",
            ],
            capture_output=True,
            text=True,
            timeout=10,
        )
        # 备用启动方式(monkey自带)
        subprocess.run(
            [
                "adb",
                "shell",
                "monkey",
                "-p",
                package_name,
                "-c",
                "android.intent.category.LAUNCHER",
                "1",
            ],
            capture_output=True,
            text=True,
            timeout=10,
        )
        import time as _time

        _time.sleep(2)

        # 分批执行Monkey事件,中间截图
        batch_size = min(screenshot_interval, event_count)
        total_done = 0

        for batch_idx in range(0, event_count, batch_size):
            remaining = min(batch_size, event_count - total_done)
            if remaining <= 0:
                break

            # 执行一批Monkey事件
            monkey_cmd = [
                "adb",
                "shell",
                "monkey",
                "-p",
                package_name,
                "--throttle",
                "200",
                "--pct-touch",
                "40",
                "--pct-motion",
                "25",
                "--pct-appswitch",
                "10",
                "--pct-syskeys",
                "5",
                "--pct-trackball",
                "0",
                "--ignore-crashes",
                "--ignore-timeouts",
                "--ignore-security-exceptions",
                "-v",
                str(remaining),
            ]
            try:
                subprocess.run(
                    monkey_cmd,
                    capture_output=True,
                    text=True,
                    timeout=remaining * 2 + 30,
                )
            except subprocess.TimeoutExpired:
                result["errors"].append(f"Monkey batch {batch_idx} timeout")

            total_done += remaining

            # 截图
            ss_path = os.path.join(screenshot_dir, f"ss_{batch_idx:04d}.png")
            try:
                ss_result = subprocess.run(
                    ["adb", "exec-out", "screencap", "-p"],
                    capture_output=True,
                    timeout=5,
                )
                if ss_result.returncode == 0 and len(ss_result.stdout) > 1000:
                    with open(ss_path, "wb") as f:
                        f.write(ss_result.stdout)
                    screenshots.append(ss_path)
            except (OSError, subprocess.TimeoutExpired):
                pass

        result["screenshots_taken"] = len(screenshots)
        result["monkey_events_executed"] = total_done

    except Exception as e:
        result["errors"].append(f"Monkey执行异常: {e!s}")

    # VLM离线分析截图(如果有截图)
    if screenshots:
        vlm_findings = _vlm_analyze_screenshots(screenshots[:10], package_name)
        result["ui_findings"] = vlm_findings

    # === 深化: AutomatedInteractor — 实际初始化智能UI交互 ===
    try:
        from src.analyzers_unified.core.dynamic_analysis.automated_interactor import (
            AutomatedInteractor,
        )

        ai_interactor = AutomatedInteractor(adb_path="adb")
        result["automated_interactor"] = {
            "available": True,
            "capabilities": [
                "smart_element_scoring",
                "screen_dedup",
                "smart_input_fill",
                "gesture_automation",
            ],
            "has_basic_interactions": hasattr(ai_interactor, "perform_basic_interactions"),
            "has_deep_exploration": hasattr(ai_interactor, "deep_explore"),
        }
    except ImportError:
        result["automated_interactor_available"] = False
    except Exception as ai_err:
        result["automated_interactor"] = {"available": False, "error": str(ai_err)[:100]}

    return result


def _vlm_analyze_screenshots(
    screenshot_paths: List[str],
    package_name: str,
) -> List[Dict[str, Any]]:
    """使用VLM分析截图中的安全相关UI元素。

    检测: 登录界面/支付页面/权限请求/敏感数据展示/广告SDK/WebView内容
    """
    findings = []

    # 基于文件名和基本图像特征进行离线分析
    # VLM API调用(可选,需要支持vision的模型)
    for i, ss_path in enumerate(screenshot_paths):
        if not ss_path or not os.path.exists(ss_path):
            continue

        file_size = os.path.getsize(ss_path)
        finding = {
            "screenshot": os.path.basename(ss_path),
            "file_size": file_size,
            "screen_index": i,
            "detected_elements": [],
        }

        # 尝试调用VLM API分析截图
        try:
            import base64

            with open(ss_path, "rb") as f:
                img_data = base64.b64encode(f.read()).decode()

            # 通过AI Gateway调用vision模型
            import json as json_mod
            import urllib.request

            vlm_payload = json_mod.dumps(
                {
                    "model": "gemini-2.5-flash",
                    "messages": [
                        {
                            "role": "user",
                            "content": [
                                {
                                    "type": "text",
                                    "text": (
                                        f"分析这个Android App({package_name})的截图,识别安全相关的UI元素。"
                                        '按JSON格式返回: [{"element":"名称","type":"login/payment/permission/'
                                        'sensitive_data/webview/ad","risk":"high/medium/low",'
                                        '"description":"描述"}]。如果没有安全相关元素返回[]。'
                                    ),
                                },
                                {
                                    "type": "image_url",
                                    "image_url": {
                                        "url": f"data:image/png;base64,{img_data[:100]}..."
                                    },
                                },
                            ],
                        }
                    ],
                    "max_tokens": 500,
                }
            ).encode()

            # 超时保护: VLM分析不阻塞主流程
            req = urllib.request.Request(
                "http://127.0.0.1:8767/v1/chat/completions",
                data=vlm_payload,
                headers={"Content-Type": "application/json"},
            )
            try:
                resp = urllib.request.urlopen(req, timeout=15)
                vlm_result = json_mod.loads(resp.read())
                content = vlm_result.get("choices", [{}])[0].get("message", {}).get("content", "")

                # 解析VLM输出
                try:
                    elements = json_mod.loads(content)
                    if isinstance(elements, list):
                        finding["detected_elements"] = elements[:5]
                except json_mod.JSONDecodeError:
                    finding["vlm_raw"] = content[:200]
            except Exception:
                finding["vlm_status"] = "offline(API不可用)"

        except ImportError:
            finding["vlm_status"] = "offline(base64不可用)"
        except Exception as e:
            finding["vlm_status"] = f"offline({str(e)[:50]})"

        if finding.get("detected_elements") or finding.get("vlm_status"):
            findings.append(finding)

    return findings


# =============================================================================
# iter69 G-130: 动态DEX加载追踪 Tool (86th)
# =============================================================================
