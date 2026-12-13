"""
自动化交互器
===========

自动化UI交互，模拟用户行为进行动态分析。

主要功能:
- UI元素识别和交互
- 手势模拟（点击、滑动、输入）
- 智能遍历算法
- 交互记录和回放
- 异常处理和恢复
"""

import asyncio
import json
import logging
import random
import re
import time
import xml.etree.ElementTree as ET
from dataclasses import dataclass
from enum import Enum
from typing import Any, Dict, List, Optional, Set, Tuple


logger = logging.getLogger(__name__)


class InteractionType(Enum):
    """交互类型"""

    TAP = "tap"
    LONG_PRESS = "long_press"
    SWIPE = "swipe"
    TEXT_INPUT = "text_input"
    KEY_EVENT = "key_event"
    BACK = "back"
    HOME = "home"
    MENU = "menu"


@dataclass
class UIElement:
    """UI元素"""

    resource_id: Optional[str]
    class_name: str
    text: Optional[str]
    content_desc: Optional[str]
    bounds: Tuple[int, int, int, int]  # left, top, right, bottom
    clickable: bool
    scrollable: bool
    checkable: bool
    enabled: bool
    index: int

    @property
    def center(self) -> Tuple[int, int]:
        """获取元素中心点"""
        x = (self.bounds[0] + self.bounds[2]) // 2
        y = (self.bounds[1] + self.bounds[3]) // 2
        return x, y

    @property
    def identifier(self) -> str:
        """获取元素标识符"""
        if self.resource_id:
            return f"id:{self.resource_id}"
        if self.text:
            return f"text:{self.text}"
        if self.content_desc:
            return f"desc:{self.content_desc}"
        return f"class:{self.class_name}[{self.index}]"


@dataclass
class InteractionRecord:
    """交互记录"""

    timestamp: float
    interaction_type: InteractionType
    target: Optional[UIElement]
    parameters: Dict[str, Any]
    screenshot_before: Optional[str]
    screenshot_after: Optional[str]
    result: bool
    error: Optional[str]


class AutomatedInteractor:
    """自动化交互器"""

    def __init__(self, adb_path: str) -> None:
        """
        初始化交互器

        Args:
            adb_path: ADB工具路径
        """
        self.adb_path = adb_path
        self.interaction_history: List[InteractionRecord] = []
        self.visited_screens: Set[str] = set()
        self.current_activity: Optional[str] = None

        # 交互策略配置
        self.max_depth = 10  # 最大遍历深度
        self.interaction_delay = 1.0  # 交互间隔（秒）
        self.screenshot_enabled = True
        self.smart_input_enabled = True

        # 智能输入数据
        self.input_data = {
            "email": ["test@example.com", "user@test.com"],
            "phone": ["1234567890", "9876543210"],
            "username": ["testuser", "demo123"],
            "password": ["Test@123", "Demo@456"],
            "search": ["test query", "sample search"],
            "text": ["Hello World", "Test Input"],
        }

    async def perform_basic_interactions(
        self, device_serial: str, duration: int = 300
    ) -> Dict[str, Any]:
        """
        执行基本交互

        Args:
            device_serial: 设备序列号
            duration: 交互持续时间（秒）

        Returns:
            交互结果统计
        """
        logger.info(f"Starting automated interactions on device {device_serial}")

        start_time = time.time()
        interaction_count = 0
        error_count = 0

        while time.time() - start_time < duration:
            try:
                # 获取当前UI布局
                ui_elements = await self._get_ui_elements(device_serial)

                if not ui_elements:
                    logger.warning("No UI elements found")
                    await asyncio.sleep(2)
                    continue

                # 获取当前Activity
                current_activity = await self._get_current_activity(device_serial)
                if current_activity:
                    self.current_activity = current_activity

                # 选择交互策略
                interaction = await self._select_interaction(ui_elements, device_serial)

                if interaction:
                    # 执行交互
                    success = await self._execute_interaction(interaction, device_serial)
                    interaction_count += 1

                    if not success:
                        error_count += 1

                    # 记录屏幕状态
                    screen_signature = await self._get_screen_signature(ui_elements)
                    self.visited_screens.add(screen_signature)

                else:
                    # 无可交互元素，尝试返回或滑动
                    await self._perform_fallback_action(device_serial)

                # 交互延迟
                await asyncio.sleep(self.interaction_delay)

            except Exception as e:
                logger.error(f"Error during interaction: {e}")
                error_count += 1
                await asyncio.sleep(2)

        # 统计结果
        results = {
            "total_interactions": interaction_count,
            "successful_interactions": interaction_count - error_count,
            "error_count": error_count,
            "duration": time.time() - start_time,
            "screens_visited": len(self.visited_screens),
            "interaction_history": len(self.interaction_history),
            "coverage_estimate": self._estimate_coverage(),
        }

        logger.info(f"Interaction completed: {results}")
        return results

    async def _get_ui_elements(self, device_serial: str) -> List[UIElement]:
        """获取UI元素列表"""
        # 获取UI层次结构
        cmd = [self.adb_path, "-s", device_serial, "shell", "uiautomator", "dump", "/sdcard/ui.xml"]

        try:
            process = await asyncio.create_subprocess_exec(
                *cmd, stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.PIPE
            )

            await process.communicate()

            # 拉取XML文件
            pull_cmd = [self.adb_path, "-s", device_serial, "pull", "/sdcard/ui.xml", "-"]
            pull_process = await asyncio.create_subprocess_exec(
                *pull_cmd, stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.PIPE
            )

            xml_data, _ = await pull_process.communicate()

            if not xml_data:
                return []

            # 解析XML
            return self._parse_ui_xml(xml_data.decode())

        except Exception as e:
            logger.error(f"Error getting UI elements: {e}")
            return []

    def _parse_ui_xml(self, xml_data: str) -> List[UIElement]:
        """解析UI XML数据"""
        elements = []

        try:
            root = ET.fromstring(xml_data)

            for node in root.iter("node"):
                # 提取属性
                resource_id = node.get("resource-id")
                class_name = node.get("class", "")
                text = node.get("text")
                content_desc = node.get("content-desc")
                bounds_str = node.get("bounds", "[0,0][0,0]")
                clickable = node.get("clickable", "false") == "true"
                scrollable = node.get("scrollable", "false") == "true"
                checkable = node.get("checkable", "false") == "true"
                enabled = node.get("enabled", "true") == "true"
                index = int(node.get("index", "0"))

                # 解析边界
                bounds_match = re.findall(r"\[(\d+),(\d+)\]", bounds_str)
                if len(bounds_match) == 2:
                    bounds = (
                        int(bounds_match[0][0]),
                        int(bounds_match[0][1]),
                        int(bounds_match[1][0]),
                        int(bounds_match[1][1]),
                    )
                else:
                    bounds = (0, 0, 0, 0)

                # 创建元素
                element = UIElement(
                    resource_id=resource_id,
                    class_name=class_name,
                    text=text,
                    content_desc=content_desc,
                    bounds=bounds,
                    clickable=clickable,
                    scrollable=scrollable,
                    checkable=checkable,
                    enabled=enabled,
                    index=index,
                )

                # 过滤无效元素
                if element.bounds[2] > element.bounds[0] and element.bounds[3] > element.bounds[1]:
                    elements.append(element)

        except Exception as e:
            logger.error(f"Error parsing UI XML: {e}")

        return elements

    async def _get_current_activity(self, device_serial: str) -> Optional[str]:
        """获取当前Activity"""
        cmd = [self.adb_path, "-s", device_serial, "shell", "dumpsys", "window", "windows"]

        try:
            process = await asyncio.create_subprocess_exec(
                *cmd, stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.PIPE
            )

            stdout, _ = await process.communicate()
            output = stdout.decode()

            # 查找当前焦点窗口
            for line in output.split("\n"):
                if "mCurrentFocus" in line or "mFocusedWindow" in line:
                    match = re.search(r"(\S+)/(\S+)}", line)
                    if match:
                        return match.group(0).strip("}")

            return None

        except Exception as e:
            logger.error(f"Error getting current activity: {e}")
            return None

    async def _select_interaction(
        self, ui_elements: List[UIElement], device_serial: str
    ) -> Optional[Dict[str, Any]]:
        """选择下一个交互"""
        # 优先处理可点击元素
        clickable_elements = [e for e in ui_elements if e.clickable and e.enabled]

        # 智能选择策略
        # 1. 优先点击未访问过的元素
        # 2. 优先点击有文本或描述的元素
        # 3. 避免系统UI元素

        scored_elements = []

        for element in clickable_elements:
            score = 0

            # 跳过系统UI
            if self._is_system_ui(element):
                continue

            # 文本权重
            if element.text:
                score += 2
            if element.content_desc:
                score += 1

            # 位置权重（中心区域优先）
            x, y = element.center
            if 200 < x < 800 and 400 < y < 1600:
                score += 1

            # 类型权重
            if "Button" in element.class_name:
                score += 2
            elif "TextView" in element.class_name and element.clickable:
                score += 1

            scored_elements.append((score, element))

        # 按分数排序
        scored_elements.sort(key=lambda x: x[0], reverse=True)

        if scored_elements:
            # 选择高分元素（带一定随机性）
            top_elements = scored_elements[:5]
            _, selected_element = random.choice(top_elements)

            # 决定交互类型
            if "EditText" in selected_element.class_name and self.smart_input_enabled:
                # 输入文本
                input_type = self._detect_input_type(selected_element)
                input_text = self._get_smart_input(input_type)

                return {
                    "type": InteractionType.TEXT_INPUT,
                    "element": selected_element,
                    "text": input_text,
                }
            # 点击
            return {"type": InteractionType.TAP, "element": selected_element}

        # 检查是否有可滑动元素
        scrollable_elements = [e for e in ui_elements if e.scrollable and e.enabled]
        if scrollable_elements:
            element = random.choice(scrollable_elements)
            return {
                "type": InteractionType.SWIPE,
                "element": element,
                "direction": random.choice(["up", "down"]),
            }

        return None

    def _is_system_ui(self, element: UIElement) -> bool:
        """判断是否为系统UI元素"""
        system_packages = [
            "com.android.systemui",
            "android:id/statusBarBackground",
            "android:id/navigationBarBackground",
        ]

        if element.resource_id:
            for pkg in system_packages:
                if pkg in element.resource_id:
                    return True

        return False

    def _detect_input_type(self, element: UIElement) -> str:
        """检测输入框类型"""
        # 基于resource_id、text、hint等判断
        identifiers = " ".join(
            [element.resource_id or "", element.text or "", element.content_desc or ""]
        ).lower()

        if any(keyword in identifiers for keyword in ["email", "mail"]):
            return "email"
        if any(keyword in identifiers for keyword in ["phone", "mobile", "number"]):
            return "phone"
        if any(keyword in identifiers for keyword in ["password", "pwd", "pass"]):
            return "password"
        if any(keyword in identifiers for keyword in ["username", "user", "name"]):
            return "username"
        if any(keyword in identifiers for keyword in ["search", "query"]):
            return "search"
        return "text"

    def _get_smart_input(self, input_type: str) -> str:
        """获取智能输入数据"""
        if input_type in self.input_data:
            return random.choice(self.input_data[input_type])
        return "test input"

    async def _execute_interaction(self, interaction: Dict[str, Any], device_serial: str) -> bool:
        """执行交互"""
        interaction_type = interaction["type"]
        element = interaction.get("element")

        # 截图前
        screenshot_before = None
        if self.screenshot_enabled:
            screenshot_before = await self._take_screenshot(device_serial, "before")

        try:
            success = False

            if interaction_type == InteractionType.TAP:
                success = await self._tap(element.center, device_serial)

            elif interaction_type == InteractionType.TEXT_INPUT:
                # 先点击输入框
                await self._tap(element.center, device_serial)
                await asyncio.sleep(0.5)

                # 清空并输入文本
                await self._clear_text(device_serial)
                success = await self._input_text(interaction["text"], device_serial)

            elif interaction_type == InteractionType.SWIPE:
                direction = interaction.get("direction", "up")
                success = await self._swipe(element.bounds, direction, device_serial)

            elif interaction_type == InteractionType.BACK:
                success = await self._press_back(device_serial)

            # 截图后
            screenshot_after = None
            if self.screenshot_enabled:
                await asyncio.sleep(0.5)
                screenshot_after = await self._take_screenshot(device_serial, "after")

            # 记录交互
            record = InteractionRecord(
                timestamp=time.time(),
                interaction_type=interaction_type,
                target=element,
                parameters=interaction,
                screenshot_before=screenshot_before,
                screenshot_after=screenshot_after,
                result=success,
                error=None if success else "Interaction failed",
            )

            self.interaction_history.append(record)

            return success

        except Exception as e:
            logger.error(f"Error executing interaction: {e}")
            return False

    async def _tap(self, position: Tuple[int, int], device_serial: str) -> bool:
        """执行点击"""
        x, y = position
        cmd = [self.adb_path, "-s", device_serial, "shell", "input", "tap", str(x), str(y)]

        try:
            process = await asyncio.create_subprocess_exec(
                *cmd, stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.PIPE
            )

            await process.communicate()
            return process.returncode == 0

        except Exception as e:
            logger.error(f"Error tapping: {e}")
            return False

    async def _input_text(self, text: str, device_serial: str) -> bool:
        """输入文本"""
        # 转义特殊字符
        escaped_text = text.replace(" ", "%s").replace('"', '\\"')

        cmd = [self.adb_path, "-s", device_serial, "shell", "input", "text", escaped_text]

        try:
            process = await asyncio.create_subprocess_exec(
                *cmd, stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.PIPE
            )

            await process.communicate()
            return process.returncode == 0

        except Exception as e:
            logger.error(f"Error inputting text: {e}")
            return False

    async def _clear_text(self, device_serial: str) -> bool:
        """清空文本"""
        # 全选
        cmd1 = [self.adb_path, "-s", device_serial, "shell", "input", "keyevent", "KEYCODE_CTRL_A"]
        # 删除
        cmd2 = [self.adb_path, "-s", device_serial, "shell", "input", "keyevent", "KEYCODE_DEL"]

        try:
            for cmd in [cmd1, cmd2]:
                process = await asyncio.create_subprocess_exec(
                    *cmd, stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.PIPE
                )
                await process.communicate()

            return True

        except Exception as e:
            logger.error(f"Error clearing text: {e}")
            return False

    async def _swipe(
        self, bounds: Tuple[int, int, int, int], direction: str, device_serial: str
    ) -> bool:
        """执行滑动"""
        left, top, right, bottom = bounds
        center_x = (left + right) // 2
        center_y = (top + bottom) // 2

        # 计算滑动起止点
        if direction == "up":
            start_x, start_y = center_x, bottom - 100
            end_x, end_y = center_x, top + 100
        elif direction == "down":
            start_x, start_y = center_x, top + 100
            end_x, end_y = center_x, bottom - 100
        elif direction == "left":
            start_x, start_y = right - 100, center_y
            end_x, end_y = left + 100, center_y
        else:  # right
            start_x, start_y = left + 100, center_y
            end_x, end_y = right - 100, center_y

        cmd = [
            self.adb_path,
            "-s",
            device_serial,
            "shell",
            "input",
            "swipe",
            str(start_x),
            str(start_y),
            str(end_x),
            str(end_y),
            "300",
        ]

        try:
            process = await asyncio.create_subprocess_exec(
                *cmd, stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.PIPE
            )

            await process.communicate()
            return process.returncode == 0

        except Exception as e:
            logger.error(f"Error swiping: {e}")
            return False

    async def _press_back(self, device_serial: str) -> bool:
        """按返回键"""
        cmd = [self.adb_path, "-s", device_serial, "shell", "input", "keyevent", "KEYCODE_BACK"]

        try:
            process = await asyncio.create_subprocess_exec(
                *cmd, stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.PIPE
            )

            await process.communicate()
            return process.returncode == 0

        except Exception as e:
            logger.error(f"Error pressing back: {e}")
            return False

    async def _take_screenshot(self, device_serial: str, suffix: str) -> Optional[str]:
        """截图"""
        timestamp = int(time.time())
        filename = f"screenshot_{timestamp}_{suffix}.png"

        cmd = [
            self.adb_path,
            "-s",
            device_serial,
            "shell",
            "screencap",
            "-p",
            f"/sdcard/{filename}",
        ]

        try:
            process = await asyncio.create_subprocess_exec(
                *cmd, stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.PIPE
            )

            await process.communicate()

            if process.returncode == 0:
                return filename

        except Exception as e:
            logger.error(f"Error taking screenshot: {e}")

        return None

    async def _get_screen_signature(self, ui_elements: List[UIElement]) -> str:
        """获取屏幕签名（用于去重）"""
        # 基于可交互元素生成签名
        interactive_elements = [
            e for e in ui_elements if (e.clickable or e.scrollable) and e.enabled
        ]

        signature_parts = []
        for element in sorted(interactive_elements, key=lambda e: (e.bounds[1], e.bounds[0])):
            part = f"{element.class_name}:{element.identifier}"
            signature_parts.append(part)

        return "|".join(signature_parts[:20])  # 限制长度

    async def _perform_fallback_action(self, device_serial: str) -> None:
        """执行后备动作"""
        # 随机选择一个后备动作
        actions = [
            lambda: self._press_back(device_serial),
            lambda: self._swipe((100, 400, 900, 1600), "up", device_serial),
            lambda: self._swipe((100, 400, 900, 1600), "down", device_serial),
        ]

        action = random.choice(actions)
        await action()

    def _estimate_coverage(self) -> float:
        """估算UI覆盖率"""
        # 基于访问的屏幕数和交互次数的简单估算
        if not self.interaction_history:
            return 0.0

        unique_elements = set()
        for record in self.interaction_history:
            if record.target:
                unique_elements.add(record.target.identifier)

        # 假设一个应用平均有50-100个独特的可交互元素
        estimated_total = 75
        coverage = min(len(unique_elements) / estimated_total, 1.0)

        return round(coverage * 100, 2)
