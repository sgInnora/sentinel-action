import os

from dotenv import load_dotenv


# 加载环境变量
load_dotenv(dotenv_path=os.path.join(os.path.dirname(__file__), "../.env"))
"""
Email Service - 电子邮件发送服务
提供电子邮件发送功能，支持验证邮件、重置密码邮件等
"""

import logging
import os
import smtplib
from email.mime.multipart import MIMEMultipart
from email.mime.text import MIMEText
from email.utils import formatdate
from pathlib import Path
from typing import Any, Dict, List, Optional

import aiofiles
import aiosmtplib
import jinja2


# 配置日志
logger = logging.getLogger(__name__)

# 邮件配置
SMTP_HOST = os.getenv("SMTP_HOST", "localhost")
SMTP_PORT = int(os.getenv("SMTP_PORT", "25"))
SMTP_USER = os.getenv("SMTP_USER", "")
SMTP_PASSWORD = os.getenv("SMTP_PASSWORD", "")
SMTP_USE_TLS = os.getenv("SMTP_USE_TLS", "false").lower() == "true"
EMAIL_FROM = os.getenv("EMAIL_FROM", "noreply@example.com")
EMAIL_FROM_NAME = os.getenv("EMAIL_FROM_NAME", "Rever分析系统")

# 模板目录
TEMPLATES_DIR = os.getenv("EMAIL_TEMPLATES_DIR", "app/templates/email")

# 加载模板引擎
template_env = jinja2.Environment(loader=jinja2.FileSystemLoader(TEMPLATES_DIR), autoescape=True)

# 确保模板目录存在
os.makedirs(TEMPLATES_DIR, exist_ok=True)


class EmailClient:
    """电子邮件客户端类"""

    def __init__(
        self,
        host: str = SMTP_HOST,
        port: int = SMTP_PORT,
        username: str = SMTP_USER,
        password: str = SMTP_PASSWORD,
        use_tls: bool = SMTP_USE_TLS,
        default_sender: str = EMAIL_FROM,
        default_sender_name: str = EMAIL_FROM_NAME,
    ):
        """初始化电子邮件客户端"""
        self.host = host
        self.port = port
        self.username = username
        self.password = password
        self.use_tls = use_tls
        self.default_sender = default_sender
        self.default_sender_name = default_sender_name

    async def send_email_async(
        self,
        recipient: str,
        subject: str,
        body_html: str,
        body_text: str = None,
        cc: List[str] = None,
        bcc: List[str] = None,
        reply_to: str = None,
        sender: str = None,
        sender_name: str = None,
    ) -> bool:
        """异步发送电子邮件"""
        if not sender:
            sender = self.default_sender

        if not sender_name:
            sender_name = self.default_sender_name

        # 创建消息
        message = MIMEMultipart("alternative")
        message["Subject"] = subject
        message["From"] = f"{sender_name} <{sender}>"
        message["To"] = recipient
        message["Date"] = formatdate(localtime=True)

        if cc:
            message["Cc"] = ", ".join(cc)
        if reply_to:
            message["Reply-To"] = reply_to

        # 添加纯文本和HTML内容
        if body_text:
            message.attach(MIMEText(body_text, "plain", "utf-8"))
        message.attach(MIMEText(body_html, "html", "utf-8"))

        # 创建收件人列表
        recipients = [recipient]
        if cc:
            recipients.extend(cc)
        if bcc:
            recipients.extend(bcc)

        try:
            # 发送邮件
            if self.username and self.password:
                await aiosmtplib.send(
                    message,
                    hostname=self.host,
                    port=self.port,
                    username=self.username,
                    password=self.password,
                    use_tls=self.use_tls,
                    recipients=recipients,
                    sender=sender,
                )
            else:
                await aiosmtplib.send(
                    message,
                    hostname=self.host,
                    port=self.port,
                    use_tls=self.use_tls,
                    recipients=recipients,
                    sender=sender,
                )

            logger.info(f"已成功发送邮件到: {recipient}, 主题: {subject}")
            return True

        except Exception as e:
            logger.error(f"发送邮件失败: {e!s}")
            return False

    def send_email(
        self,
        recipient: str,
        subject: str,
        body_html: str,
        body_text: str = None,
        cc: List[str] = None,
        bcc: List[str] = None,
        reply_to: str = None,
        sender: str = None,
        sender_name: str = None,
    ) -> bool:
        """同步发送电子邮件"""
        if not sender:
            sender = self.default_sender

        if not sender_name:
            sender_name = self.default_sender_name

        # 创建消息
        message = MIMEMultipart("alternative")
        message["Subject"] = subject
        message["From"] = f"{sender_name} <{sender}>"
        message["To"] = recipient
        message["Date"] = formatdate(localtime=True)

        if cc:
            message["Cc"] = ", ".join(cc)
        if reply_to:
            message["Reply-To"] = reply_to

        # 添加纯文本和HTML内容
        if body_text:
            message.attach(MIMEText(body_text, "plain", "utf-8"))
        message.attach(MIMEText(body_html, "html", "utf-8"))

        # 创建收件人列表
        recipients = [recipient]
        if cc:
            recipients.extend(cc)
        if bcc:
            recipients.extend(bcc)

        try:
            # 连接SMTP服务器
            if self.use_tls:
                smtp = smtplib.SMTP(self.host, self.port)
                smtp.starttls()
            else:
                smtp = smtplib.SMTP(self.host, self.port)

            # 如果提供了凭据，则登录
            if self.username and self.password:
                smtp.login(self.username, self.password)

            # 发送邮件
            smtp.sendmail(sender, recipients, message.as_string())
            smtp.quit()

            logger.info(f"已成功发送邮件到: {recipient}, 主题: {subject}")
            return True

        except Exception as e:
            logger.error(f"发送邮件失败: {e!s}")
            return False

    async def send_template_email_async(
        self,
        recipient: str,
        template_name: str,
        subject: str,
        template_vars: Dict[str, Any] = None,
        cc: List[str] = None,
        bcc: List[str] = None,
        reply_to: str = None,
        sender: str = None,
        sender_name: str = None,
    ) -> bool:
        """使用模板异步发送电子邮件"""
        if not template_vars:
            template_vars = {}

        try:
            # 加载HTML模板
            html_template = template_env.get_template(f"{template_name}.html")
            body_html = html_template.render(**template_vars)

            # 尝试加载纯文本模板（如果存在）
            try:
                text_template = template_env.get_template(f"{template_name}.txt")
                body_text = text_template.render(**template_vars)
            except Exception:
                # 如果纯文本模板不存在，则不使用纯文本
                body_text = None

            # 发送邮件
            return await self.send_email_async(
                recipient=recipient,
                subject=subject,
                body_html=body_html,
                body_text=body_text,
                cc=cc,
                bcc=bcc,
                reply_to=reply_to,
                sender=sender,
                sender_name=sender_name,
            )

        except Exception as e:
            logger.error(f"加载模板或发送模板邮件失败: {e!s}")
            return False

    def send_template_email(
        self,
        recipient: str,
        template_name: str,
        subject: str,
        template_vars: Dict[str, Any] = None,
        cc: List[str] = None,
        bcc: List[str] = None,
        reply_to: str = None,
        sender: str = None,
        sender_name: str = None,
    ) -> bool:
        """使用模板同步发送电子邮件"""
        if not template_vars:
            template_vars = {}

        try:
            # 加载HTML模板
            html_template = template_env.get_template(f"{template_name}.html")
            body_html = html_template.render(**template_vars)

            # 尝试加载纯文本模板（如果存在）
            try:
                text_template = template_env.get_template(f"{template_name}.txt")
                body_text = text_template.render(**template_vars)
            except Exception:
                # 如果纯文本模板不存在，则不使用纯文本
                body_text = None

            # 发送邮件
            return self.send_email(
                recipient=recipient,
                subject=subject,
                body_html=body_html,
                body_text=body_text,
                cc=cc,
                bcc=bcc,
                reply_to=reply_to,
                sender=sender,
                sender_name=sender_name,
            )

        except Exception as e:
            logger.error(f"加载模板或发送模板邮件失败: {e!s}")
            return False


# 默认邮件客户端实例
email_client = EmailClient()


async def send_verification_email(email: str, username: str, verification_link: str) -> bool:
    """发送验证电子邮件"""
    template_vars = {
        "username": username,
        "verification_link": verification_link,
        "support_email": os.getenv("SUPPORT_EMAIL", "support@example.com"),
        "company_name": os.getenv("COMPANY_NAME", "Rever 分析系统"),
        "company_address": os.getenv("COMPANY_ADDRESS", ""),
    }

    # 确保模板文件存在
    await ensure_email_template("email_verification")

    return await email_client.send_template_email_async(
        recipient=email,
        template_name="email_verification",
        subject="请验证您的电子邮件地址",
        template_vars=template_vars,
    )


async def send_password_reset_email(email: str, username: str, reset_link: str) -> bool:
    """发送密码重置电子邮件"""
    template_vars = {
        "username": username,
        "reset_link": reset_link,
        "support_email": os.getenv("SUPPORT_EMAIL", "support@example.com"),
        "company_name": os.getenv("COMPANY_NAME", "Rever 分析系统"),
        "company_address": os.getenv("COMPANY_ADDRESS", ""),
    }

    # 确保模板文件存在
    await ensure_email_template("password_reset")

    return await email_client.send_template_email_async(
        recipient=email,
        template_name="password_reset",
        subject="重置您的密码",
        template_vars=template_vars,
    )


async def send_welcome_email(email: str, username: str, credits: int = 0) -> bool:
    """发送欢迎电子邮件"""
    template_vars = {
        "username": username,
        "credits": credits,
        "dashboard_url": os.getenv("FRONTEND_URL", "http://localhost:3000") + "/dashboard",
        "support_email": os.getenv("SUPPORT_EMAIL", "support@example.com"),
        "company_name": os.getenv("COMPANY_NAME", "Rever 分析系统"),
        "company_address": os.getenv("COMPANY_ADDRESS", ""),
    }

    # 确保模板文件存在
    await ensure_email_template("welcome")

    return await email_client.send_template_email_async(
        recipient=email,
        template_name="welcome",
        subject="欢迎使用 Rever 分析系统",
        template_vars=template_vars,
    )


async def send_invoice_email(
    email: str,
    username: str,
    invoice_number: str,
    amount: float,
    credits: int,
    payment_method: str,
    payment_date: str,
    download_link: str,
) -> bool:
    """发送发票电子邮件"""
    template_vars = {
        "username": username,
        "invoice_number": invoice_number,
        "amount": amount,
        "credits": credits,
        "payment_method": payment_method,
        "payment_date": payment_date,
        "download_link": download_link,
        "support_email": os.getenv("SUPPORT_EMAIL", "support@example.com"),
        "company_name": os.getenv("COMPANY_NAME", "Rever 分析系统"),
        "company_address": os.getenv("COMPANY_ADDRESS", ""),
    }

    # 确保模板文件存在
    await ensure_email_template("invoice")

    return await email_client.send_template_email_async(
        recipient=email,
        template_name="invoice",
        subject=f"您的发票 #{invoice_number}",
        template_vars=template_vars,
    )


async def send_credits_transfer_email(
    email: str, username: str, credits: int, sender_username: str, message: str, new_balance: int
) -> bool:
    """发送积分转账电子邮件"""
    template_vars = {
        "username": username,
        "credits": credits,
        "sender_username": sender_username,
        "message": message,
        "new_balance": new_balance,
        "dashboard_url": os.getenv("FRONTEND_URL", "http://localhost:3000") + "/dashboard",
        "support_email": os.getenv("SUPPORT_EMAIL", "support@example.com"),
        "company_name": os.getenv("COMPANY_NAME", "Rever 分析系统"),
    }

    # 确保模板文件存在
    await ensure_email_template("credits_transfer")

    return await email_client.send_template_email_async(
        recipient=email,
        template_name="credits_transfer",
        subject=f"您收到了 {credits} 积分",
        template_vars=template_vars,
    )


async def ensure_email_template(template_name: str) -> None:
    """确保电子邮件模板文件存在，如果不存在则创建默认模板"""
    html_path = Path(TEMPLATES_DIR) / f"{template_name}.html"
    text_path = Path(TEMPLATES_DIR) / f"{template_name}.txt"

    # 创建HTML模板（如果不存在）
    if not html_path.exists():
        if template_name == "email_verification":
            await create_default_verification_templates()
        elif template_name == "password_reset":
            await create_default_password_reset_templates()
        elif template_name == "welcome":
            await create_default_welcome_templates()
        elif template_name == "invoice":
            await create_default_invoice_templates()
        elif template_name == "credits_transfer":
            await create_default_credits_transfer_templates()


async def create_default_verification_templates() -> None:
    """创建默认的电子邮件验证模板"""
    html_content = """
    <!DOCTYPE html>
    <html>
    <head>
        <meta charset="UTF-8">
        <title>验证您的电子邮件地址</title>
        <style>
            body { font-family: Arial, sans-serif; line-height: 1.6; }
            .container { max-width: 600px; margin: 0 auto; padding: 20px; }
            .header { text-align: center; margin-bottom: 20px; }
            .content { background-color: #f7f7f7; padding: 20px; border-radius: 5px; }
            .button { display: inline-block; background-color: #4CAF50; color: white; text-decoration: none; padding: 10px 20px; border-radius: 5px; margin: 20px 0; }
            .footer { margin-top: 20px; font-size: 12px; color: #777; text-align: center; }
        </style>
    </head>
    <body>
        <div class="container">
            <div class="header">
                <h2>验证您的电子邮件地址</h2>
            </div>
            <div class="content">
                <p>您好 {{ username }}，</p>
                <p>感谢您注册 Rever 分析系统。请点击下方按钮验证您的电子邮件地址：</p>
                <p style="text-align: center;">
                    <a href="{{ verification_link }}" class="button">验证电子邮件</a>
                </p>
                <p>或者，您可以复制下面的链接并粘贴到浏览器中：</p>
                <p>{{ verification_link }}</p>
                <p>此链接将在24小时后过期。</p>
                <p>如果您没有注册 Rever 分析系统，请忽略此邮件。</p>
            </div>
            <div class="footer">
                <p>&copy; {{ company_name }} | 如需帮助，请联系 {{ support_email }}</p>
                <p>{{ company_address }}</p>
            </div>
        </div>
    </body>
    </html>
    """

    text_content = """
    验证您的电子邮件地址

    您好 {{ username }}，

    感谢您注册 Rever 分析系统。请访问以下链接验证您的电子邮件地址：

    {{ verification_link }}

    此链接将在24小时后过期。

    如果您没有注册 Rever 分析系统，请忽略此邮件。

    © {{ company_name }} | 如需帮助，请联系 {{ support_email }}
    {{ company_address }}
    """

    html_path = Path(TEMPLATES_DIR) / "email_verification.html"
    text_path = Path(TEMPLATES_DIR) / "email_verification.txt"

    async with aiofiles.open(html_path, "w", encoding="utf-8") as f:
        await f.write(html_content)

    async with aiofiles.open(text_path, "w", encoding="utf-8") as f:
        await f.write(text_content)


async def create_default_password_reset_templates() -> None:
    """创建默认的密码重置模板"""
    html_content = """
    <!DOCTYPE html>
    <html>
    <head>
        <meta charset="UTF-8">
        <title>重置您的密码</title>
        <style>
            body { font-family: Arial, sans-serif; line-height: 1.6; }
            .container { max-width: 600px; margin: 0 auto; padding: 20px; }
            .header { text-align: center; margin-bottom: 20px; }
            .content { background-color: #f7f7f7; padding: 20px; border-radius: 5px; }
            .button { display: inline-block; background-color: #4CAF50; color: white; text-decoration: none; padding: 10px 20px; border-radius: 5px; margin: 20px 0; }
            .footer { margin-top: 20px; font-size: 12px; color: #777; text-align: center; }
        </style>
    </head>
    <body>
        <div class="container">
            <div class="header">
                <h2>重置您的密码</h2>
            </div>
            <div class="content">
                <p>您好 {{ username }}，</p>
                <p>我们收到了重置您 Rever 分析系统密码的请求。请点击下方按钮创建新密码：</p>
                <p style="text-align: center;">
                    <a href="{{ reset_link }}" class="button">重置密码</a>
                </p>
                <p>或者，您可以复制下面的链接并粘贴到浏览器中：</p>
                <p>{{ reset_link }}</p>
                <p>此链接将在1小时后过期。</p>
                <p>如果您没有请求重置密码，请忽略此邮件。</p>
            </div>
            <div class="footer">
                <p>&copy; {{ company_name }} | 如需帮助，请联系 {{ support_email }}</p>
                <p>{{ company_address }}</p>
            </div>
        </div>
    </body>
    </html>
    """

    text_content = """
    重置您的密码

    您好 {{ username }}，

    我们收到了重置您 Rever 分析系统密码的请求。请访问以下链接创建新密码：

    {{ reset_link }}

    此链接将在1小时后过期。

    如果您没有请求重置密码，请忽略此邮件。

    © {{ company_name }} | 如需帮助，请联系 {{ support_email }}
    {{ company_address }}
    """

    html_path = Path(TEMPLATES_DIR) / "password_reset.html"
    text_path = Path(TEMPLATES_DIR) / "password_reset.txt"

    async with aiofiles.open(html_path, "w", encoding="utf-8") as f:
        await f.write(html_content)

    async with aiofiles.open(text_path, "w", encoding="utf-8") as f:
        await f.write(text_content)


async def create_default_welcome_templates() -> None:
    """创建默认的欢迎邮件模板"""
    html_content = """
    <!DOCTYPE html>
    <html>
    <head>
        <meta charset="UTF-8">
        <title>欢迎使用 Rever 分析系统</title>
        <style>
            body { font-family: Arial, sans-serif; line-height: 1.6; }
            .container { max-width: 600px; margin: 0 auto; padding: 20px; }
            .header { text-align: center; margin-bottom: 20px; }
            .content { background-color: #f7f7f7; padding: 20px; border-radius: 5px; }
            .button { display: inline-block; background-color: #4CAF50; color: white; text-decoration: none; padding: 10px 20px; border-radius: 5px; margin: 20px 0; }
            .footer { margin-top: 20px; font-size: 12px; color: #777; text-align: center; }
            .credit-box { background-color: #e9f7ef; padding: 15px; border-radius: 5px; text-align: center; margin: 20px 0; }
        </style>
    </head>
    <body>
        <div class="container">
            <div class="header">
                <h2>欢迎使用 Rever 分析系统</h2>
            </div>
            <div class="content">
                <p>您好 {{ username }}，</p>
                <p>感谢您注册 Rever 分析系统。您的账户已经准备就绪，现在可以开始使用我们的服务了。</p>

                <div class="credit-box">
                    <h3>您的初始积分余额</h3>
                    <p style="font-size: 24px; font-weight: bold;">{{ credits }} 积分</p>
                </div>

                <p>Rever 分析系统提供了强大的二进制文件分析功能，可以帮助您更好地理解程序的内部结构和行为。</p>

                <p>以下是一些快速入门的步骤：</p>
                <ol>
                    <li>上传您的二进制文件</li>
                    <li>选择分析引擎和配置</li>
                    <li>查看分析结果和可视化</li>
                    <li>生成分析报告</li>
                </ol>

                <p style="text-align: center;">
                    <a href="{{ dashboard_url }}" class="button">进入控制面板</a>
                </p>

                <p>如果您有任何问题或需要帮助，请随时联系我们的支持团队。</p>
            </div>
            <div class="footer">
                <p>&copy; {{ company_name }} | 如需帮助，请联系 {{ support_email }}</p>
                <p>{{ company_address }}</p>
            </div>
        </div>
    </body>
    </html>
    """

    text_content = """
    欢迎使用 Rever 分析系统

    您好 {{ username }}，

    感谢您注册 Rever 分析系统。您的账户已经准备就绪，现在可以开始使用我们的服务了。

    您的初始积分余额: {{ credits }} 积分

    Rever 分析系统提供了强大的二进制文件分析功能，可以帮助您更好地理解程序的内部结构和行为。

    以下是一些快速入门的步骤：
    1. 上传您的二进制文件
    2. 选择分析引擎和配置
    3. 查看分析结果和可视化
    4. 生成分析报告

    访问控制面板：{{ dashboard_url }}

    如果您有任何问题或需要帮助，请随时联系我们的支持团队。

    © {{ company_name }} | 如需帮助，请联系 {{ support_email }}
    {{ company_address }}
    """

    html_path = Path(TEMPLATES_DIR) / "welcome.html"
    text_path = Path(TEMPLATES_DIR) / "welcome.txt"

    async with aiofiles.open(html_path, "w", encoding="utf-8") as f:
        await f.write(html_content)

    async with aiofiles.open(text_path, "w", encoding="utf-8") as f:
        await f.write(text_content)


async def create_default_invoice_templates() -> None:
    """创建默认的发票邮件模板"""
    html_content = """
    <!DOCTYPE html>
    <html>
    <head>
        <meta charset="UTF-8">
        <title>您的发票 #{{ invoice_number }}</title>
        <style>
            body { font-family: Arial, sans-serif; line-height: 1.6; }
            .container { max-width: 600px; margin: 0 auto; padding: 20px; }
            .header { text-align: center; margin-bottom: 20px; }
            .content { background-color: #f7f7f7; padding: 20px; border-radius: 5px; }
            .button { display: inline-block; background-color: #4CAF50; color: white; text-decoration: none; padding: 10px 20px; border-radius: 5px; margin: 20px 0; }
            .footer { margin-top: 20px; font-size: 12px; color: #777; text-align: center; }
            .invoice-box { border: 1px solid #ddd; padding: 20px; border-radius: 5px; margin: 20px 0; }
            .amount { font-size: 18px; font-weight: bold; }
            table { width: 100%; border-collapse: collapse; }
            table th, table td { padding: 8px; text-align: left; border-bottom: 1px solid #ddd; }
        </style>
    </head>
    <body>
        <div class="container">
            <div class="header">
                <h2>您的收据</h2>
            </div>
            <div class="content">
                <p>您好 {{ username }}，</p>
                <p>感谢您购买积分。以下是您的交易收据：</p>

                <div class="invoice-box">
                    <h3>收据 #{{ invoice_number }}</h3>
                    <table>
                        <tr>
                            <th>日期</th>
                            <td>{{ payment_date }}</td>
                        </tr>
                        <tr>
                            <th>支付方式</th>
                            <td>{{ payment_method }}</td>
                        </tr>
                        <tr>
                            <th>积分数量</th>
                            <td>{{ credits }}</td>
                        </tr>
                        <tr>
                            <th>金额</th>
                            <td class="amount">￥{{ amount }}</td>
                        </tr>
                    </table>
                </div>

                <p style="text-align: center;">
                    <a href="{{ download_link }}" class="button">下载收据</a>
                </p>

                <p>如果您有任何问题，请联系我们的支持团队。</p>
            </div>
            <div class="footer">
                <p>&copy; {{ company_name }} | 如需帮助，请联系 {{ support_email }}</p>
                <p>{{ company_address }}</p>
            </div>
        </div>
    </body>
    </html>
    """

    text_content = """
    您的收据 #{{ invoice_number }}

    您好 {{ username }}，

    感谢您购买积分。以下是您的交易收据：

    收据 #{{ invoice_number }}
    日期: {{ payment_date }}
    支付方式: {{ payment_method }}
    积分数量: {{ credits }}
    金额: ￥{{ amount }}

    下载收据: {{ download_link }}

    如果您有任何问题，请联系我们的支持团队。

    © {{ company_name }} | 如需帮助，请联系 {{ support_email }}
    {{ company_address }}
    """

    html_path = Path(TEMPLATES_DIR) / "invoice.html"
    text_path = Path(TEMPLATES_DIR) / "invoice.txt"

    async with aiofiles.open(html_path, "w", encoding="utf-8") as f:
        await f.write(html_content)

    async with aiofiles.open(text_path, "w", encoding="utf-8") as f:
        await f.write(text_content)


async def create_default_credits_transfer_templates() -> None:
    """创建默认的积分转账模板"""
    html_content = """
    <!DOCTYPE html>
    <html>
    <head>
        <meta charset="UTF-8">
        <title>您收到了积分转账</title>
        <style>
            body { font-family: Arial, sans-serif; line-height: 1.6; }
            .container { max-width: 600px; margin: 0 auto; padding: 20px; }
            .header { text-align: center; margin-bottom: 20px; }
            .content { background-color: #f7f7f7; padding: 20px; border-radius: 5px; }
            .button { display: inline-block; background-color: #4CAF50; color: white; text-decoration: none; padding: 10px 20px; border-radius: 5px; margin: 20px 0; }
            .footer { margin-top: 20px; font-size: 12px; color: #777; text-align: center; }
            .credits-box { background-color: #e9f7ef; padding: 15px; border-radius: 5px; text-align: center; margin: 20px 0; }
            .message-box { background-color: #f9f9f9; padding: 15px; border-radius: 5px; margin: 20px 0; font-style: italic; }
        </style>
    </head>
    <body>
        <div class="container">
            <div class="header">
                <h2>您收到了积分转账</h2>
            </div>
            <div class="content">
                <p>您好 {{ username }}，</p>
                <p><strong>{{ sender_username }}</strong> 向您转账了积分。</p>

                <div class="credits-box">
                    <h3>收到的积分</h3>
                    <p style="font-size: 24px; font-weight: bold;">{{ credits }} 积分</p>
                    <p>您的新积分余额: {{ new_balance }} 积分</p>
                </div>

                {% if message %}
                <div class="message-box">
                    <p>留言:</p>
                    <p>{{ message }}</p>
                </div>
                {% endif %}

                <p style="text-align: center;">
                    <a href="{{ dashboard_url }}" class="button">查看我的积分</a>
                </p>

                <p>如果您有任何问题，请联系我们的支持团队。</p>
            </div>
            <div class="footer">
                <p>&copy; {{ company_name }} | 如需帮助，请联系 {{ support_email }}</p>
            </div>
        </div>
    </body>
    </html>
    """

    text_content = """
    您收到了积分转账

    您好 {{ username }}，

    {{ sender_username }} 向您转账了积分。

    收到的积分: {{ credits }} 积分
    您的新积分余额: {{ new_balance }} 积分

    {% if message %}
    留言:
    {{ message }}
    {% endif %}

    查看我的积分: {{ dashboard_url }}

    如果您有任何问题，请联系我们的支持团队。

    © {{ company_name }} | 如需帮助，请联系 {{ support_email }}
    """

    html_path = Path(TEMPLATES_DIR) / "credits_transfer.html"
    text_path = Path(TEMPLATES_DIR) / "credits_transfer.txt"

    async with aiofiles.open(html_path, "w", encoding="utf-8") as f:
        await f.write(html_content)

    async with aiofiles.open(text_path, "w", encoding="utf-8") as f:
        await f.write(text_content)
