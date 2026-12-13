#!/usr/bin/env python3

"""
Telegram通知工具
-----------------
用于发送Telegram通知消息，特别是安全分析漏洞通知。
支持文本消息、图片和文件发送。
"""

import base64
import json
import logging
import os
import tempfile
import time
import traceback
from datetime import datetime
from typing import Any, Dict, List, Optional, Tuple, Union

import requests
from requests.exceptions import ConnectionError, HTTPError, RequestException, Timeout


# 配置日志
logging.basicConfig(
    level=logging.INFO, format="%(asctime)s - %(name)s - %(levelname)s - %(message)s"
)
logger = logging.getLogger("telegram_notifier")


class TelegramNotifier:
    """Telegram通知工具类"""

    def __init__(self, bot_token: Optional[str] = None, chat_id: Optional[str] = None) -> None:
        """
        初始化Telegram通知工具

        Args:
            bot_token: Telegram Bot Token，如果为None则从环境变量读取
            chat_id: Telegram聊天ID，如果为None则从环境变量读取
        """
        # 尝试从环境变量获取配置
        self.bot_token = bot_token or os.environ.get("TELEGRAM_BOT_TOKEN")
        self.chat_id = chat_id or os.environ.get("TELEGRAM_CHAT_ID")

        # 验证配置是否有效
        self.enabled = self.bot_token is not None and self.chat_id is not None

        if not self.enabled:
            missing = []
            if not self.bot_token:
                missing.append("TELEGRAM_BOT_TOKEN")
            if not self.chat_id:
                missing.append("TELEGRAM_CHAT_ID")
            logger.warning(f"Telegram通知功能未启用，缺少必要配置: {', '.join(missing)}")
        else:
            logger.info("Telegram通知功能已启用")

        # API基础URL
        self.api_base_url = f"https://api.telegram.org/bot{self.bot_token}" if self.enabled else ""

    def _diagnose_telegram_api(self) -> Dict[str, Any]:
        """
        诊断Telegram API连接问题，获取详细的错误信息
        自动执行，无需交互确认

        Returns:
            Dict: 包含诊断结果的字典
        """
        results = {
            "success": False,
            "issues": [],
            "details": {},
            "recommendations": [],
            "auto_mode": True,  # 标记为自动模式
        }

        # 设置更短的超时时间，避免长时间挂起
        timeout = 3

        # 检查bot_token是否有效
        try:
            url = f"https://api.telegram.org/bot{self.bot_token}/getMe"
            response = requests.get(url, timeout=timeout)

            if response.status_code == 200:
                results["details"]["bot_info"] = response.json().get("result", {})
                results["success"] = True
            elif response.status_code == 401:
                results["issues"].append("bot_token无效")
                results["recommendations"].append("请检查TELEGRAM_BOT_TOKEN环境变量或参数是否正确")
            else:
                results["issues"].append(f"API调用返回非预期状态码: {response.status_code}")
                results["details"]["error_response"] = response.text

        except (ConnectionError, Timeout):
            # 合并连接错误和超时处理
            results["issues"].append("连接Telegram API失败或超时")
            results["recommendations"].append("请检查网络连接")
            results["details"]["connection_status"] = "无法连接"
            # 在自动模式下不重试，直接跳过
            return results

        except Exception as e:
            results["issues"].append(f"诊断过程中出错: {e!s}")
            results["details"]["error"] = str(e)
            # 在自动模式下不重试，直接跳过
            return results

        # 如果bot_token有效，检查chat_id
        if results["success"] and not results["issues"]:
            try:
                url = f"https://api.telegram.org/bot{self.bot_token}/getChat"
                response = requests.post(url, json={"chat_id": self.chat_id}, timeout=timeout)

                if response.status_code == 200:
                    results["details"]["chat_info"] = response.json().get("result", {})
                elif response.status_code == 400:
                    results["issues"].append("chat_id无效")
                    results["recommendations"].append(
                        "请检查TELEGRAM_CHAT_ID环境变量或参数是否正确"
                    )
                    results["success"] = False
                else:
                    results["issues"].append(f"获取聊天信息失败: {response.status_code}")
                    results["details"]["chat_error"] = response.text
                    results["success"] = False
            except Exception as e:
                results["issues"].append(f"验证chat_id时出错: {e!s}")
                results["success"] = False
                results["details"]["chat_error"] = str(e)

        return results

    def send_message(
        self, message: str, disable_notification: bool = False, auto_mode: bool = True
    ) -> bool:
        """
        发送文本消息（全自动模式）

        Args:
            message: 要发送的消息内容
            disable_notification: 是否静音通知
            auto_mode: 是否使用自动模式（无交互）

        Returns:
            bool: 发送是否成功
        """
        if not self.enabled:
            logger.warning("Telegram通知功能未启用，无法发送消息")
            return False

        # 检查模拟模式
        if self.bot_token == "sample_token_for_testing":
            logger.info("使用测试令牌，模拟发送消息成功")
            return True

        logger.info(f"发送Telegram消息: {message[:50]}...")

        try:
            url = f"{self.api_base_url}/sendMessage"
            payload = {
                "chat_id": self.chat_id,
                "text": message,
                "parse_mode": "HTML",
                "disable_notification": disable_notification,
            }

            # 添加重试机制
            max_retries = 2 if auto_mode else 3  # 自动模式减少重试次数
            retry_delay = 1.5 if auto_mode else 2  # 自动模式缩短重试间隔
            max_timeout = 5 if auto_mode else 10  # 自动模式缩短超时时间

            for attempt in range(max_retries):
                try:
                    response = requests.post(url, json=payload, timeout=max_timeout)

                    if response.status_code == 200:
                        logger.info("Telegram消息发送成功")
                        return True
                    if response.status_code == 429:
                        # 遇到限流问题
                        try:
                            retry_after = (
                                response.json()
                                .get("parameters", {})
                                .get("retry_after", retry_delay)
                            )
                            # 自动模式下限制最大等待时间
                            if auto_mode and retry_after > 3:
                                retry_after = 3
                        except Exception:
                            retry_after = retry_delay

                        logger.warning(f"Telegram API限流，将在{retry_after}秒后重试...")
                        time.sleep(retry_after)
                        continue
                    elif response.status_code in [401, 404]:
                        # 认证问题或chat_id无效
                        logger.error(
                            f"Telegram API认证错误: {response.status_code} {response.text}"
                        )
                        # 自动模式下简化错误处理
                        if auto_mode:
                            logger.error("Telegram API认证失败，跳过通知发送")
                            return False

                        diagnose_results = self._diagnose_telegram_api()
                        logger.error(
                            f"Telegram API诊断结果: {json.dumps(diagnose_results, ensure_ascii=False, indent=2)}"
                        )
                        return False
                    elif response.status_code >= 500:
                        # 服务器错误，自动模式下直接跳过
                        if auto_mode and attempt > 0:
                            logger.warning("Telegram服务器错误，自动模式跳过剩余重试")
                            return False

                        # 非自动模式或首次重试
                        logger.warning(f"Telegram服务器错误 ({response.status_code})，尝试重试...")
                        time.sleep(retry_delay)  # 自动模式不用指数退避
                        continue
                    else:
                        # 其他错误，自动模式少重试一次
                        logger.error(
                            f"Telegram消息发送失败: {response.status_code} {response.text}"
                        )
                        if auto_mode:
                            # 自动模式下，简化重试逻辑
                            if attempt < max_retries - 1:
                                time.sleep(retry_delay)
                                continue
                            return False
                        # 非自动模式，尝试多次
                        if attempt < max_retries - 1:
                            time.sleep(retry_delay * (attempt + 1))  # 指数退避
                            continue
                        return False

                except (ConnectionError, Timeout) as e:
                    # 网络错误，自动模式减少重试
                    logger.warning(
                        f"连接Telegram API时出错 (尝试 {attempt + 1}/{max_retries}): {e!s}"
                    )
                    if auto_mode and attempt > 0:
                        logger.warning("自动模式下跳过额外重试")
                        return False

                    if attempt < max_retries - 1:
                        delay = retry_delay if auto_mode else retry_delay * (attempt + 1)
                        time.sleep(delay)
                        continue
                    else:
                        logger.error("达到最大重试次数，放弃发送")
                        return False

            return False  # 所有重试都失败

        except Exception as e:
            logger.error(f"发送Telegram消息时出错: {e!s}")
            if auto_mode:
                # 自动模式下简化错误处理，不输出详细堆栈
                logger.warning("自动模式下跳过消息发送")
                return False
            logger.debug(traceback.format_exc())
            return False

    def send_photo(
        self,
        photo_path_or_base64: str,
        caption: Optional[str] = None,
        is_base64: bool = False,
        disable_notification: bool = False,
        auto_mode: bool = True,
    ) -> bool:
        """
        发送图片（支持自动模式，无需交互）

        Args:
            photo_path_or_base64: 图片文件路径或Base64编码的图片数据
            caption: 图片说明文字
            is_base64: 是否是Base64编码的图片数据
            disable_notification: 是否静音通知
            auto_mode: 是否使用自动模式（无交互）

        Returns:
            bool: 发送是否成功
        """
        if not self.enabled:
            logger.warning("Telegram通知功能未启用，无法发送图片")
            return False

        # 检查模拟模式
        if self.bot_token == "sample_token_for_testing":
            logger.info("使用测试令牌，模拟发送图片成功")
            return True

        logger.info(
            "发送Telegram图片" + (f": {photo_path_or_base64[:30]}..." if not is_base64 else "")
        )

        try:
            # 自动模式下设置较短的超时时间
            timeout = 5 if auto_mode else 10
            url = f"{self.api_base_url}/sendPhoto"

            # 准备请求参数
            params = {"chat_id": self.chat_id, "disable_notification": disable_notification}

            if caption:
                params["caption"] = caption
                params["parse_mode"] = "HTML"

            # 处理Base64图片数据
            if is_base64:
                try:
                    # 创建临时文件
                    temp_dir = tempfile.gettempdir()
                    temp_path = os.path.join(temp_dir, f"telegram_image_{int(time.time())}.png")

                    # 去除可能的Base64前缀，如"data:image/png;base64,"
                    if "," in photo_path_or_base64:
                        photo_path_or_base64 = photo_path_or_base64.split(",")[1]

                    # 移除可能的填充空格和换行符
                    photo_path_or_base64 = photo_path_or_base64.strip().replace("\n", "")

                    # 尝试处理不规范的base64（简化版）
                    try:
                        # 解码Base64并写入临时文件
                        image_data = base64.b64decode(photo_path_or_base64, validate=True)
                    except Exception as e:
                        if auto_mode:
                            # 自动模式下简化修复尝试
                            try:
                                # 尝试修复填充
                                padding_needed = len(photo_path_or_base64) % 4
                                if padding_needed:
                                    photo_path_or_base64 += "=" * (4 - padding_needed)
                                image_data = base64.b64decode(photo_path_or_base64)
                            except Exception:
                                # 自动模式下出错直接使用默认图片
                                logger.warning("Base64解码失败，自动模式下使用默认图片")
                                return self._send_default_photo(params, url, auto_mode)
                        else:
                            logger.warning(f"标准Base64解码失败，尝试修复填充: {e!s}")
                            # 尝试修复填充
                            padding_needed = len(photo_path_or_base64) % 4
                            if padding_needed:
                                photo_path_or_base64 += "=" * (4 - padding_needed)
                            image_data = base64.b64decode(photo_path_or_base64)

                    # 写入临时文件
                    with open(temp_path, "wb") as temp_file:
                        temp_file.write(image_data)

                    logger.debug(f"临时图片文件已创建: {temp_path}")

                    # 发送临时文件
                    response = None
                    try:
                        with open(temp_path, "rb") as photo:
                            files = {"photo": photo}
                            response = requests.post(
                                url, params=params, files=files, timeout=timeout
                            )
                    finally:
                        # 无论请求是否成功，都删除临时文件
                        try:
                            os.remove(temp_path)
                            logger.debug("临时图片文件已删除")
                        except Exception as e:
                            logger.warning(f"删除临时图片文件失败: {e!s}")

                except Exception as e:
                    logger.error(f"处理Base64图片数据出错: {e!s}")
                    if auto_mode:
                        # 自动模式下使用默认图片，不打印详细堆栈
                        return self._send_default_photo(params, url, auto_mode)
                    logger.debug(traceback.format_exc())
                    return self._send_default_photo(params, url, auto_mode)
            else:
                # 发送文件路径指定的图片
                if not os.path.exists(photo_path_or_base64):
                    logger.error(f"图片文件不存在: {photo_path_or_base64}")
                    return self._send_default_photo(params, url, auto_mode)
                try:
                    with open(photo_path_or_base64, "rb") as photo:
                        files = {"photo": photo}
                        response = requests.post(url, params=params, files=files, timeout=timeout)
                except (ConnectionError, Timeout) as e:
                    # 网络错误或超时
                    logger.warning(f"发送图片时网络错误: {e!s}")
                    if auto_mode:
                        # 自动模式下不重试
                        return False
                    # 尝试默认图片
                    return self._send_default_photo(params, url, auto_mode)

            # 处理响应
            if response and response.status_code == 200:
                logger.info("Telegram图片发送成功")
                return True
            if response:
                # 自动模式下简化错误处理
                if auto_mode:
                    logger.error(f"Telegram图片发送失败: {response.status_code}")
                    return False
                logger.error(f"Telegram图片发送失败: {response.status_code} {response.text}")
                return self._send_default_photo(params, url, auto_mode)
            logger.error("未能获取响应")
            return False

        except Exception as e:
            logger.error(f"发送Telegram图片时出错: {e!s}")
            if auto_mode:
                # 自动模式下简化错误处理
                return False
            logger.debug(traceback.format_exc())
            return False

    def _send_default_photo(self, params: Dict[str, Any], url: str, auto_mode: bool = True) -> bool:
        """
        发送默认图片（内部方法）

        Args:
            params: 请求参数
            url: API URL
            auto_mode: 是否自动模式

        Returns:
            bool: 发送是否成功
        """
        # 自动模式下设置较短的超时时间
        timeout = 5 if auto_mode else 10

        # 尝试使用备用图片
        logger.info("尝试使用备用图片发送...")
        default_image_path = os.path.join(os.path.dirname(__file__), "../../logo.png")

        # 如果找不到logo.png，使用最小占位图
        if not os.path.exists(default_image_path):
            logger.warning("备用图片不存在，创建占位图...")
            default_image_path = os.path.join(tempfile.gettempdir(), "placeholder.png")

            # 创建一个1x1像素的占位PNG图像
            try:
                with open(default_image_path, "wb") as f:
                    # 1x1像素的PNG图像的base64编码
                    placeholder = base64.b64decode(
                        "iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR42mP8z8BQDwAEhQGAhKmMIQAAAABJRU5ErkJggg=="
                    )
                    f.write(placeholder)
            except Exception as e:
                logger.error(f"创建占位图失败: {e!s}")
                return False

        try:
            with open(default_image_path, "rb") as photo:
                files = {"photo": photo}
                response = requests.post(url, params=params, files=files, timeout=timeout)

            if response.status_code == 200:
                logger.info("备用图片发送成功")
                return True
            logger.error(f"备用图片发送失败: {response.status_code}")
            return False

        except Exception as e:
            logger.error(f"发送备用图片时出错: {e!s}")
            return False

    def send_document(
        self,
        document_path: str,
        caption: Optional[str] = None,
        disable_notification: bool = False,
        auto_mode: bool = True,
    ) -> bool:
        """
        发送文档文件（支持自动模式，无需交互）

        Args:
            document_path: 文档文件路径
            caption: 文档说明文字
            disable_notification: 是否静音通知
            auto_mode: 是否使用自动模式（无交互）

        Returns:
            bool: 发送是否成功
        """
        if not self.enabled:
            logger.warning("Telegram通知功能未启用，无法发送文档")
            return False

        # 检查模拟模式
        if self.bot_token == "sample_token_for_testing":
            logger.info("使用测试令牌，模拟发送文档成功")
            return True

        # 自动模式下设置较短的超时时间
        timeout = 5 if auto_mode else 10

        # 如果文件不存在，生成临时文本文件
        if not os.path.exists(document_path):
            logger.error(f"文档文件不存在: {document_path}")
            # 尝试生成临时文本文件
            try:
                temp_dir = tempfile.gettempdir()
                temp_path = os.path.join(temp_dir, f"telegram_doc_{int(time.time())}.txt")
                with open(temp_path, "w", encoding="utf-8") as f:
                    f.write(
                        f"安全验证报告(备用文件)\n\n时间: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}\n\n这是一个自动生成的备用文件，原始文件无法访问。"
                    )
                document_path = temp_path
                logger.info(f"已创建备用文档: {document_path}")
            except Exception as e:
                logger.error(f"创建备用文档失败: {e!s}")
                if auto_mode:
                    # 自动模式下跳过，不重试
                    return False
                return False

        logger.info(f"发送Telegram文档: {document_path}")

        try:
            url = f"{self.api_base_url}/sendDocument"

            # 准备请求参数
            params = {"chat_id": self.chat_id, "disable_notification": disable_notification}

            if caption:
                params["caption"] = caption
                params["parse_mode"] = "HTML"

            # 使用简化的错误处理逻辑
            temp_file_created = (
                document_path.startswith(tempfile.gettempdir()) and "telegram_doc_" in document_path
            )

            try:
                # 发送文件
                with open(document_path, "rb") as document:
                    files = {"document": document}
                    response = requests.post(url, params=params, files=files, timeout=timeout)
            except (ConnectionError, Timeout) as e:
                # 处理网络错误
                logger.warning(f"发送文档时网络错误: {e!s}")
                if auto_mode:
                    # 自动模式下跳过
                    return False
                # 非自动模式重试一次（以后可以增加更复杂的重试逻辑）
                try:
                    with open(document_path, "rb") as document:
                        files = {"document": document}
                        response = requests.post(
                            url, params=params, files=files, timeout=timeout * 1.5
                        )
                except Exception:
                    return False

            # 如果是临时文件，删除它（无论发送成功与否）
            if temp_file_created:
                try:
                    os.remove(document_path)
                    logger.debug("临时文档文件已删除")
                except Exception as e:
                    logger.warning(f"删除临时文档文件失败: {e!s}")

            # 处理响应
            if response.status_code == 200:
                logger.info("Telegram文档发送成功")
                return True
            # 自动模式下简化错误信息
            if auto_mode:
                logger.error(f"Telegram文档发送失败: {response.status_code}")
                return False
            logger.error(f"Telegram文档发送失败: {response.status_code} {response.text}")
            return False

        except Exception as e:
            logger.error(f"发送Telegram文档时出错: {e!s}")
            if auto_mode:
                # 自动模式下简化错误处理
                return False
            logger.debug(traceback.format_exc())
            return False

    def send_vulnerability_alert(
        self,
        apk_name: str,
        verification_results: Dict[str, Any],
        output_dir: str,
        auto_mode: bool = True,
        force_send: bool = False,
        skip_send: bool = False,
    ) -> bool:
        """
        发送漏洞警报（支持自动模式，无需交互）

        Args:
            apk_name: APK文件名
            verification_results: 验证结果
            output_dir: 输出目录，用于查找报告文件
            auto_mode: 是否使用自动模式（无交互）
            force_send: 强制发送，无论风险级别
            skip_send: 跳过所有通知

        Returns:
            bool: 发送是否成功
        """
        if not self.enabled:
            logger.warning("Telegram通知功能未启用，无法发送漏洞警报")
            return False

        # 检查模拟模式
        if self.bot_token == "sample_token_for_testing":
            logger.info("使用测试令牌，模拟发送漏洞警报成功")
            return True

        # 优先检查是否跳过通知
        if skip_send:
            logger.info("已设置跳过通知，不发送漏洞警报")
            return True

        logger.info(f"为APK {apk_name} 发送漏洞警报")

        try:
            # 设置较短的超时和尝试次数，减少阻塞时间
            max_attempts = 1 if auto_mode else 2

            # 提取摘要信息
            summary = verification_results.get("summary", {})
            total_verifications = summary.get("total_verifications", 0)
            passed = summary.get("passed", 0)
            failed = summary.get("failed", 0)
            critical_risks = summary.get("critical_risks", 0)
            high_risks = summary.get("high_risks", 0)

            # 决定是否发送通知
            should_send = force_send or critical_risks > 0 or high_risks > 0

            if not should_send:
                logger.info("未检测到严重或高风险漏洞，且未设置强制发送，不发送警报")
                return True

            # 构建消息
            timestamp = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
            message = f"""<b>⚠️ APK安全漏洞警报 ⚠️</b>

<b>APK:</b> {apk_name}
<b>分析时间:</b> {timestamp}
<b>验证结果摘要:</b>
- 验证项目总数: {total_verifications}
- 通过: {passed}
- 未通过: {failed}
- 严重风险: <b>{critical_risks}</b>
- 高风险: <b>{high_risks}</b>

<b>检测到的主要漏洞:</b>
"""
            # 添加关键风险信息
            results = verification_results.get("results", [])
            threat_details_added = False

            for result in results:
                # 只关注严重和高风险，或者在强制发送时包含所有风险
                risk_level = result.get("risk_level")
                if force_send or risk_level in ["Critical", "High"]:
                    verification_type = result.get("verification_type")
                    details = result.get("details", "").split(".")[0]  # 只取第一句

                    message += f"- <b>{verification_type}</b> ({risk_level}): {details}\n"
                    threat_details_added = True

            # 如果没有添加任何威胁详情（可能是因为强制发送但没有问题），添加一个默认消息
            if not threat_details_added:
                message += (
                    "- 未检测到严重或高风险漏洞，但由于设置了强制发送选项，系统仍生成此通知\n"
                )

            # 添加报告链接信息
            message += f"\n<i>详细的安全验证报告已生成，请查看输出目录: {output_dir}</i>"

            # 发送文本消息（自动模式）
            text_sent = self.send_message(message, auto_mode=auto_mode)

            # 限制重试次数和发送附件数量，减少阻塞时间
            remaining_attempts = max_attempts

            # 查找并发送HTML报告作为文档
            doc_sent = True  # 默认为成功
            if remaining_attempts > 0 and text_sent:
                html_report = None

                # 避免遍历整个目录树，只检查安全验证目录
                security_dir = os.path.join(output_dir, "security_verification")
                if os.path.exists(security_dir) and os.path.isdir(security_dir):
                    for file in os.listdir(security_dir):
                        if file.endswith(".html") and "security_verification" in file:
                            html_report = os.path.join(security_dir, file)
                            break

                if html_report and os.path.exists(html_report):
                    doc_sent = self.send_document(
                        html_report,
                        caption=f"APK {apk_name} 安全验证报告 ({timestamp})",
                        auto_mode=auto_mode,
                    )
                    remaining_attempts -= 1
                else:
                    # 无报告可发送，但不影响整体结果
                    logger.warning("未找到HTML报告，跳过发送")

            # 如果有证据截图，发送第一张
            evidence_sent = True  # 默认成功
            if remaining_attempts > 0 and text_sent and doc_sent:
                screenshot_found = False

                # 仅查找第一个高风险或严重风险项目的截图
                for result in results:
                    if result.get("risk_level") in ["Critical", "High"] and result.get("evidence"):
                        for evidence in result.get("evidence", []):
                            if "screenshot" in evidence:
                                screenshot = evidence.get("screenshot")
                                if screenshot:
                                    evidence_sent = self.send_photo(
                                        screenshot,
                                        caption=f"APK {apk_name} - {result.get('verification_type')} 证据截图",
                                        is_base64=True,
                                        auto_mode=auto_mode,
                                    )
                                    screenshot_found = True
                                    break
                        if screenshot_found:
                            break

                # 未找到截图也不影响整体结果
                if not screenshot_found:
                    logger.info("未找到漏洞证据截图，跳过发送")

            # 在自动模式下不再发送更多的附件了

            # 返回发送结果
            success = text_sent  # 至少文本消息要发送成功
            return success

        except Exception as e:
            logger.error(f"发送漏洞警报时出错: {e!s}")
            if auto_mode:
                # 自动模式下简化错误处理
                logger.warning("自动模式下跳过剩余通知发送")
                return False
            logger.debug(traceback.format_exc())
            return False


# 单例模式，全局通知器
_notifier = None


def get_notifier() -> TelegramNotifier:
    """获取全局Telegram通知器实例"""
    global _notifier
    if _notifier is None:
        _notifier = TelegramNotifier()
    return _notifier


def send_vulnerability_notification(
    apk_name: str,
    verification_results: Dict[str, Any],
    output_dir: str,
    force_send: bool = False,
    skip_send: bool = False,
    auto_mode: bool = True,
) -> bool:
    """
    发送漏洞通知的便捷函数（支持自动模式，无需交互）

    Args:
        apk_name: APK文件名
        verification_results: 验证结果
        output_dir: 输出目录
        force_send: 强制发送通知，即使没有高风险或严重问题
        skip_send: 跳过所有通知
        auto_mode: 是否使用自动模式（无交互）

    Returns:
        bool: 发送是否成功
    """
    notifier = get_notifier()
    return notifier.send_vulnerability_alert(
        apk_name,
        verification_results,
        output_dir,
        auto_mode=auto_mode,
        force_send=force_send,
        skip_send=skip_send,
    )


# 简单的测试函数
def _test() -> None:
    """测试Telegram通知功能"""
    notifier = TelegramNotifier()

    if not notifier.enabled:
        print("请设置环境变量 TELEGRAM_BOT_TOKEN 和 TELEGRAM_CHAT_ID 以启用Telegram通知功能")
        return

    # 测试发送文本消息
    notifier.send_message("这是一条测试消息，来自APK分析系统")

    # 测试发送漏洞警报
    mock_results = {
        "summary": {
            "total_verifications": 5,
            "passed": 3,
            "failed": 2,
            "critical_risks": 1,
            "high_risks": 1,
        },
        "results": [
            {
                "verification_type": "SQL注入验证",
                "risk_level": "Critical",
                "details": "检测到SQL注入漏洞，可能导致未授权数据访问。",
                "evidence": [
                    {
                        "title": "SQL注入漏洞",
                        "description": "应用中发现未参数化的SQL查询",
                        "screenshot": "iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR42mP8z8BQDwAEhQGAhKmMIQAAAABJRU5ErkJggg==",
                    }
                ],
            },
            {
                "verification_type": "XSS漏洞验证",
                "risk_level": "High",
                "details": "检测到跨站脚本漏洞，允许运行不受信任的JavaScript代码。",
                "evidence": [
                    {
                        "title": "存储型XSS漏洞",
                        "description": "WebView中未适当过滤用户输入",
                        "screenshot": "iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR42mNkYPiSBgABNAGGBJNZbwAAAABJRU5ErkJggg==",
                    }
                ],
            },
        ],
    }

    notifier.send_vulnerability_alert("测试APK.apk", mock_results, "/tmp")


if __name__ == "__main__":
    _test()
