import os

from dotenv import load_dotenv


# 加载环境变量
load_dotenv(dotenv_path=os.path.join(os.path.dirname(__file__), "../.env"))
"""
Credits Service - 积分管理服务
提供积分管理、交易、消费计算等功能
"""

import json
import logging
import math
import os
import random
import string
import uuid
from datetime import UTC, datetime, timedelta
from typing import Any, Dict, List, Optional, Tuple

from sqlalchemy.orm import Session

from .. import schemas
from ..handlers import (
    models,  # ORM 模型 (待办C: 原 `from .. import models` 指向 Pydantic 包, 缺 CreditTransaction 等 ORM 类)
)
from ..services import email


# 配置日志
logger = logging.getLogger(__name__)

# 默认积分计算配置
DEFAULT_FREE_CREDITS = int(os.getenv("DEFAULT_FREE_CREDITS", "100"))  # 新用户免费积分
DEFAULT_REFERRAL_CREDITS = int(os.getenv("DEFAULT_REFERRAL_CREDITS", "50"))  # 推荐奖励积分
DEFAULT_ANALYSIS_BASE_COST = int(os.getenv("DEFAULT_ANALYSIS_BASE_COST", "10"))  # 基础分析成本
DEFAULT_COMPARISON_BASE_COST = int(os.getenv("DEFAULT_COMPARISON_BASE_COST", "15"))  # 基础比较成本
DEFAULT_REPORT_BASE_COST = int(os.getenv("DEFAULT_REPORT_BASE_COST", "5"))  # 基础报告生成成本
DEFAULT_FEATURE_COST_MULTIPLIER = float(
    os.getenv("DEFAULT_FEATURE_COST_MULTIPLIER", "1.5")
)  # 高级功能成本倍数


def generate_random_code(length: int = 8) -> str:
    """生成随机兑换码"""
    characters = string.ascii_uppercase + string.digits
    # 排除容易混淆的字符
    characters = characters.replace("0", "").replace("O", "").replace("1", "").replace("I", "")

    # 生成随机代码
    code = "".join(random.choice(characters) for i in range(length))

    # 添加连字符使其更易于阅读
    if length >= 8:
        code = f"{code[:4]}-{code[4:]}"

    return code


def generate_referral_code(user_id: int) -> str:
    """生成推荐码"""
    # 使用用户ID和随机字符串生成推荐码
    random_part = "".join(random.choice(string.ascii_uppercase) for i in range(4))
    return f"R{user_id:04d}{random_part}"


def generate_invoice_number() -> str:
    """生成发票编号"""
    timestamp = datetime.now(UTC).strftime("%Y%m%d%H%M")
    random_part = "".join(random.choice(string.digits) for i in range(4))
    return f"INV-{timestamp}-{random_part}"


def calculate_analysis_cost(
    file_size_mb: float, engines: List[str], features: List[str], db: Session
) -> int:
    """
    计算分析任务的积分成本

    Args:
        file_size_mb: 文件大小（MB）
        engines: 使用的引擎列表
        features: 使用的特性列表
        db: 数据库会话

    Returns:
        积分成本
    """
    # 基础成本
    base_cost = DEFAULT_ANALYSIS_BASE_COST

    # 引擎成本
    engine_cost = 0
    for engine_name in engines:
        # 查询引擎成本配置
        engine_config = (
            db.query(models.EngineCost)
            .filter(models.EngineCost.engine_name == engine_name, models.EngineCost.is_active)
            .first()
        )

        if engine_config:
            # 基础引擎成本
            engine_cost += engine_config.base_cost

            # 基于文件大小的额外成本
            if engine_config.unit_cost:
                engine_cost += math.ceil(file_size_mb * engine_config.unit_cost)
        else:
            # 使用默认成本
            engine_cost += 5

    # 特性成本
    feature_cost = 0
    for feature_name in features:
        # 查询特性成本配置
        feature_config = (
            db.query(models.FeatureCost)
            .filter(
                models.FeatureCost.feature_name == feature_name,
                models.FeatureCost.is_active,
            )
            .first()
        )

        if feature_config:
            # 基础特性成本
            feature_cost += feature_config.base_cost

            # 基于单位的额外成本
            if feature_config.unit_cost and feature_config.unit_type == "file_size":
                extra_cost = math.ceil(file_size_mb * feature_config.unit_cost)

                # 应用最小/最大限制
                if feature_config.max_cost:
                    extra_cost = min(extra_cost, feature_config.max_cost)
                extra_cost = max(extra_cost, feature_config.min_cost)

                feature_cost += extra_cost
        else:
            # 使用默认成本
            feature_cost += math.ceil(DEFAULT_FEATURE_COST_MULTIPLIER * base_cost)

    # 总成本
    total_cost = base_cost + engine_cost + feature_cost

    # 应用文件大小的基础调整
    # 非常小的文件 (<1MB) 可以享受折扣
    if file_size_mb < 1:
        total_cost = max(1, math.ceil(total_cost * 0.7))  # 最少1积分
    # 大文件有额外成本
    elif file_size_mb > 100:
        size_factor = 1.0 + (file_size_mb - 100) / 100 * 0.5  # 每超过100MB增加50%
        size_factor = min(size_factor, 3.0)  # 最多增加3倍
        total_cost = math.ceil(total_cost * size_factor)

    return total_cost


def calculate_comparison_cost(
    file1_size_mb: float,
    file2_size_mb: float,
    comparison_type: str,
    features: List[str],
    db: Session,
) -> int:
    """
    计算比较任务的积分成本

    Args:
        file1_size_mb: 第一个文件大小（MB）
        file2_size_mb: 第二个文件大小（MB）
        comparison_type: 比较类型
        features: 使用的特性列表
        db: 数据库会话

    Returns:
        积分成本
    """
    # 基础成本
    base_cost = DEFAULT_COMPARISON_BASE_COST

    # 比较类型成本调整
    type_multiplier = 1.0
    if comparison_type == "binary":
        type_multiplier = 1.5
    elif comparison_type == "code_flow":
        type_multiplier = 2.0
    elif comparison_type == "security":
        type_multiplier = 1.8

    # 调整基础成本
    base_cost = math.ceil(base_cost * type_multiplier)

    # 特性成本
    feature_cost = 0
    for feature_name in features:
        # 查询特性成本配置
        feature_config = (
            db.query(models.FeatureCost)
            .filter(
                models.FeatureCost.feature_name == feature_name,
                models.FeatureCost.category == "comparison",
                models.FeatureCost.is_active,
            )
            .first()
        )

        if feature_config:
            # 基础特性成本
            feature_cost += feature_config.base_cost

            # 基于文件大小的额外成本
            if feature_config.unit_cost and feature_config.unit_type == "file_size":
                # 使用两个文件的平均大小
                avg_size = (file1_size_mb + file2_size_mb) / 2
                extra_cost = math.ceil(avg_size * feature_config.unit_cost)

                # 应用最小/最大限制
                if feature_config.max_cost:
                    extra_cost = min(extra_cost, feature_config.max_cost)
                extra_cost = max(extra_cost, feature_config.min_cost)

                feature_cost += extra_cost
        else:
            # 使用默认成本
            feature_cost += math.ceil(DEFAULT_FEATURE_COST_MULTIPLIER * base_cost)

    # 总成本
    total_cost = base_cost + feature_cost

    # 应用文件大小的基础调整
    # 使用两个文件的总大小
    total_size = file1_size_mb + file2_size_mb
    if total_size < 2:
        total_cost = max(1, math.ceil(total_cost * 0.7))  # 最少1积分
    elif total_size > 200:
        size_factor = 1.0 + (total_size - 200) / 200 * 0.5  # 每超过200MB增加50%
        size_factor = min(size_factor, 3.0)  # 最多增加3倍
        total_cost = math.ceil(total_cost * size_factor)

    return total_cost


def calculate_report_cost(
    report_type: str, entity_type: str, output_format: str, db: Session
) -> int:
    """
    计算报告生成的积分成本

    Args:
        report_type: 报告类型
        entity_type: 实体类型（analysis, comparison, batch）
        output_format: 输出格式
        db: 数据库会话

    Returns:
        积分成本
    """
    # 基础成本
    base_cost = DEFAULT_REPORT_BASE_COST

    # 报告类型成本调整
    type_multiplier = 1.0
    if report_type == "detailed":
        type_multiplier = 1.5
    elif report_type == "executive":
        type_multiplier = 2.0
    elif report_type == "custom":
        type_multiplier = 2.5

    # 实体类型成本调整
    entity_multiplier = 1.0
    if entity_type == "comparison":
        entity_multiplier = 1.3
    elif entity_type == "batch":
        entity_multiplier = 1.8

    # 格式成本调整
    format_cost = 0
    if output_format == "pdf":
        format_cost = 2
    elif output_format == "docx":
        format_cost = 3

    # 总成本
    total_cost = math.ceil(base_cost * type_multiplier * entity_multiplier) + format_cost

    return total_cost


def calculate_api_cost(feature_name: str, params: Dict[str, Any], db: Session) -> int:
    """
    计算API调用的积分成本

    Args:
        feature_name: API特性名称
        params: API参数
        db: 数据库会话

    Returns:
        积分成本
    """
    # 查询API特性成本配置
    feature_config = (
        db.query(models.FeatureCost)
        .filter(
            models.FeatureCost.feature_name == feature_name,
            models.FeatureCost.category == "api",
            models.FeatureCost.is_active,
        )
        .first()
    )

    if feature_config:
        # 基础特性成本
        cost = feature_config.base_cost

        # 根据参数调整成本
        if feature_name == "analysis":
            # 分析API成本基于文件大小和引擎数量
            file_size = params.get("file_size_mb", 1)
            engines = params.get("engines", ["default"])

            # 每个额外引擎增加成本
            engine_factor = max(1, len(engines) * 0.5)

            # 文件大小调整
            size_factor = 1.0
            if file_size > 50:
                size_factor = 1.0 + (file_size - 50) / 50 * 0.3

            cost = math.ceil(cost * engine_factor * size_factor)

        elif feature_name == "comparison":
            # 比较API成本基于文件大小和比较类型
            comparison_type = params.get("comparison_type", "basic")

            # 比较类型调整
            type_factor = 1.0
            if comparison_type in ["binary", "code_flow", "security"]:
                type_factor = 1.5

            cost = math.ceil(cost * type_factor)

        # 应用最小成本限制
        cost = max(cost, feature_config.min_cost)

        # 应用最大成本限制（如果有）
        if feature_config.max_cost:
            cost = min(cost, feature_config.max_cost)

        return cost
    # 使用默认成本
    return 5  # 默认API调用成本


async def add_user_credits(
    db: Session,
    user_id: int,
    amount: int,
    transaction_type: str,
    description: str,
    entity_type: Optional[str] = None,
    entity_id: Optional[int] = None,
) -> Tuple[bool, Optional[models.CreditTransaction]]:
    """
    为用户添加积分

    Args:
        db: 数据库会话
        user_id: 用户ID
        amount: 积分数量（正数）
        transaction_type: 交易类型
        description: 交易描述
        entity_type: 相关实体类型
        entity_id: 相关实体ID

    Returns:
        成功标志和交易记录
    """
    if amount <= 0:
        logger.error(f"尝试添加非正数积分: {amount}")
        return False, None

    try:
        # 获取用户
        user = db.query(models.User).filter(models.User.id == user_id).first()
        if not user:
            logger.error(f"用户不存在: {user_id}")
            return False, None

        # 计算新余额
        new_balance = user.credits + amount

        # 更新用户积分
        user.credits = new_balance

        # 创建交易记录
        transaction = models.CreditTransaction(
            user_id=user_id,
            amount=amount,
            transaction_type=transaction_type,
            entity_type=entity_type,
            entity_id=entity_id,
            description=description,
            balance_after=new_balance,
        )

        db.add(transaction)
        db.commit()
        db.refresh(transaction)

        logger.info(f"用户 {user_id} 添加了 {amount} 积分，新余额: {new_balance}")
        return True, transaction

    except Exception as e:
        db.rollback()
        logger.error(f"添加积分失败: {e!s}")
        return False, None


async def deduct_user_credits(
    db: Session,
    user_id: int,
    amount: int,
    transaction_type: str,
    description: str,
    entity_type: Optional[str] = None,
    entity_id: Optional[int] = None,
) -> Tuple[bool, Optional[models.CreditTransaction]]:
    """
    从用户扣除积分

    Args:
        db: 数据库会话
        user_id: 用户ID
        amount: 积分数量（正数）
        transaction_type: 交易类型
        description: 交易描述
        entity_type: 相关实体类型
        entity_id: 相关实体ID

    Returns:
        成功标志和交易记录
    """
    if amount <= 0:
        logger.error(f"尝试扣除非正数积分: {amount}")
        return False, None

    try:
        # 获取用户
        user = db.query(models.User).filter(models.User.id == user_id).first()
        if not user:
            logger.error(f"用户不存在: {user_id}")
            return False, None

        # 检查积分余额
        if user.credits < amount:
            logger.warning(f"用户 {user_id} 积分不足: 当前 {user.credits}, 需要 {amount}")
            return False, None

        # 计算新余额
        new_balance = user.credits - amount

        # 更新用户积分
        user.credits = new_balance

        # 创建交易记录
        transaction = models.CreditTransaction(
            user_id=user_id,
            amount=-amount,  # 使用负数表示扣除
            transaction_type=transaction_type,
            entity_type=entity_type,
            entity_id=entity_id,
            description=description,
            balance_after=new_balance,
        )

        db.add(transaction)
        db.commit()
        db.refresh(transaction)

        logger.info(f"用户 {user_id} 扣除了 {amount} 积分，新余额: {new_balance}")
        return True, transaction

    except Exception as e:
        db.rollback()
        logger.error(f"扣除积分失败: {e!s}")
        return False, None


async def transfer_credits(
    db: Session, sender_id: int, recipient_id: int, amount: int, message: Optional[str] = None
) -> Tuple[bool, Optional[models.CreditTransfer]]:
    """
    在用户之间转移积分

    Args:
        db: 数据库会话
        sender_id: 发送者ID
        recipient_id: 接收者ID
        amount: 积分数量
        message: 转账留言

    Returns:
        成功标志和转账记录
    """
    if amount <= 0:
        logger.error(f"尝试转账非正数积分: {amount}")
        return False, None

    # 检查发送者和接收者是否是同一个用户
    if sender_id == recipient_id:
        logger.error("不能向自己转账")
        return False, None

    try:
        # 获取发送者
        sender = db.query(models.User).filter(models.User.id == sender_id).first()
        if not sender:
            logger.error(f"发送者不存在: {sender_id}")
            return False, None

        # 获取接收者
        recipient = db.query(models.User).filter(models.User.id == recipient_id).first()
        if not recipient:
            logger.error(f"接收者不存在: {recipient_id}")
            return False, None

        # 检查发送者积分余额
        if sender.credits < amount:
            logger.warning(f"发送者 {sender_id} 积分不足: 当前 {sender.credits}, 需要 {amount}")
            return False, None

        # 扣除发送者积分
        sender.credits -= amount

        # 增加接收者积分
        recipient.credits += amount

        # 创建转账记录
        transfer = models.CreditTransfer(
            sender_id=sender_id, recipient_id=recipient_id, amount=amount, message=message
        )

        # 创建发送者交易记录
        sender_transaction = models.CreditTransaction(
            user_id=sender_id,
            amount=-amount,
            transaction_type="transfer_out",
            entity_type="credit_transfer",
            entity_id=transfer.id,
            description=f"向用户 {recipient.username} 转账 {amount} 积分",
            balance_after=sender.credits,
        )

        # 创建接收者交易记录
        recipient_transaction = models.CreditTransaction(
            user_id=recipient_id,
            amount=amount,
            transaction_type="transfer_in",
            entity_type="credit_transfer",
            entity_id=transfer.id,
            description=f"从用户 {sender.username} 收到 {amount} 积分",
            balance_after=recipient.credits,
        )

        db.add(transfer)
        db.add(sender_transaction)
        db.add(recipient_transaction)
        db.commit()
        db.refresh(transfer)

        # 发送邮件通知接收者
        await email.send_credits_transfer_email(
            email=recipient.email,
            username=recipient.username,
            credits=amount,
            sender_username=sender.username,
            message=message or "",
            new_balance=recipient.credits,
        )

        logger.info(f"用户 {sender_id} 向用户 {recipient_id} 转账了 {amount} 积分")
        return True, transfer

    except Exception as e:
        db.rollback()
        logger.error(f"积分转账失败: {e!s}")
        return False, None


async def create_redeem_code(
    db: Session,
    credit_amount: int,
    created_by_id: Optional[int] = None,
    expires_at: Optional[datetime] = None,
    count: int = 1,
) -> List[models.RedeemCode]:
    """
    创建积分兑换码

    Args:
        db: 数据库会话
        credit_amount: 积分数量
        created_by_id: 创建者ID（为空表示系统创建）
        expires_at: 过期时间
        count: 创建数量

    Returns:
        兑换码列表
    """
    if credit_amount <= 0:
        logger.error(f"尝试创建非正数积分兑换码: {credit_amount}")
        return []

    try:
        codes = []

        for _ in range(count):
            # 生成唯一兑换码
            while True:
                code = generate_random_code(12)
                existing = (
                    db.query(models.RedeemCode).filter(models.RedeemCode.code == code).first()
                )
                if not existing:
                    break

            # 创建兑换码记录
            redeem_code = models.RedeemCode(
                code=code,
                credit_amount=credit_amount,
                is_used=False,
                is_active=True,
                expires_at=expires_at,
                created_by_id=created_by_id,
            )

            db.add(redeem_code)
            codes.append(redeem_code)

        db.commit()

        # 刷新对象以获取ID
        for code in codes:
            db.refresh(code)

        logger.info(f"已创建 {count} 个兑换码，每个价值 {credit_amount} 积分")
        return codes

    except Exception as e:
        db.rollback()
        logger.error(f"创建兑换码失败: {e!s}")
        return []


async def redeem_code(db: Session, code: str, user_id: int) -> Tuple[bool, str, int]:
    """
    兑换积分码

    Args:
        db: 数据库会话
        code: 兑换码
        user_id: 用户ID

    Returns:
        (成功标志, 消息, 添加的积分)
    """
    try:
        # 查找兑换码
        redeem_code = db.query(models.RedeemCode).filter(models.RedeemCode.code == code).first()

        if not redeem_code:
            return False, "无效的兑换码", 0

        if redeem_code.is_used:
            return False, "此兑换码已被使用", 0

        if not redeem_code.is_active:
            return False, "此兑换码已停用", 0

        if redeem_code.expires_at and redeem_code.expires_at < datetime.now(UTC):
            return False, "此兑换码已过期", 0

        # 获取用户
        user = db.query(models.User).filter(models.User.id == user_id).first()
        if not user:
            return False, "用户不存在", 0

        # 更新兑换码状态
        redeem_code.is_used = True
        redeem_code.redeemed_by_id = user_id
        redeem_code.redeemed_at = datetime.now(UTC)

        # 添加积分给用户
        credit_amount = redeem_code.credit_amount
        success, _ = await add_user_credits(
            db=db,
            user_id=user_id,
            amount=credit_amount,
            transaction_type="redeem_code",
            description=f"兑换码 {code} 兑换",
            entity_type="redeem_code",
            entity_id=redeem_code.id,
        )

        if not success:
            return False, "积分添加失败", 0

        db.commit()

        logger.info(f"用户 {user_id} 成功兑换了码 {code}，获得 {credit_amount} 积分")
        return True, "兑换成功", credit_amount

    except Exception as e:
        db.rollback()
        logger.error(f"兑换码兑换失败: {e!s}")
        return False, f"兑换失败: {e!s}", 0


async def get_user_transaction_history(
    db: Session,
    user_id: int,
    skip: int = 0,
    limit: int = 50,
    transaction_type: Optional[str] = None,
) -> List[models.CreditTransaction]:
    """
    获取用户交易历史

    Args:
        db: 数据库会话
        user_id: 用户ID
        skip: 跳过的记录数
        limit: 返回的记录数
        transaction_type: 交易类型过滤

    Returns:
        交易记录列表
    """
    query = db.query(models.CreditTransaction).filter(models.CreditTransaction.user_id == user_id)

    if transaction_type:
        query = query.filter(models.CreditTransaction.transaction_type == transaction_type)

    query = query.order_by(models.CreditTransaction.created_at.desc())

    return query.offset(skip).limit(limit).all()


async def get_user_transfer_history(
    db: Session, user_id: int, skip: int = 0, limit: int = 50, direction: Optional[str] = None
) -> List[models.CreditTransfer]:
    """
    获取用户转账历史

    Args:
        db: 数据库会话
        user_id: 用户ID
        skip: 跳过的记录数
        limit: 返回的记录数
        direction: 转账方向 ("sent" 或 "received")

    Returns:
        转账记录列表
    """
    if direction == "sent":
        query = db.query(models.CreditTransfer).filter(models.CreditTransfer.sender_id == user_id)
    elif direction == "received":
        query = db.query(models.CreditTransfer).filter(
            models.CreditTransfer.recipient_id == user_id
        )
    else:
        query = db.query(models.CreditTransfer).filter(
            (models.CreditTransfer.sender_id == user_id)
            | (models.CreditTransfer.recipient_id == user_id)
        )

    query = query.order_by(models.CreditTransfer.created_at.desc())

    return query.offset(skip).limit(limit).all()


def create_initial_costs(db: Session) -> None:
    """创建初始功能成本配置"""

    # 检查是否已存在功能成本配置
    if db.query(models.FeatureCost).count() > 0:
        logger.info("功能成本配置已存在，跳过初始化")
        return

    # 创建基础分析功能成本
    basic_analysis = models.FeatureCost(
        feature_name="basic_analysis",
        description="基础静态分析",
        category="analysis",
        base_cost=10,
        unit_type="file_size",
        unit_cost=0.1,  # 每MB额外成本
        min_cost=10,
        max_cost=100,
    )

    # 创建高级代码流分析功能成本
    advanced_flow = models.FeatureCost(
        feature_name="advanced_code_flow",
        description="高级代码流分析",
        category="analysis",
        base_cost=25,
        unit_type="file_size",
        unit_cost=0.2,
        min_cost=25,
        max_cost=150,
    )

    # 创建恶意代码检测功能成本
    malware_detection = models.FeatureCost(
        feature_name="malicious_code_detection",
        description="恶意代码检测",
        category="analysis",
        base_cost=30,
        unit_type="file_size",
        unit_cost=0.25,
        min_cost=30,
        max_cost=200,
    )

    # 创建基础比较功能成本
    basic_comparison = models.FeatureCost(
        feature_name="basic_comparison",
        description="基础二进制比较",
        category="comparison",
        base_cost=15,
        unit_type="file_size",
        unit_cost=0.15,
        min_cost=15,
        max_cost=120,
    )

    # 创建高级二进制差异比较功能成本
    advanced_binary_diff = models.FeatureCost(
        feature_name="advanced_binary_diff",
        description="高级二进制差异比较",
        category="comparison",
        base_cost=30,
        unit_type="file_size",
        unit_cost=0.25,
        min_cost=30,
        max_cost=180,
    )

    # 创建基础报告功能成本
    basic_report = models.FeatureCost(
        feature_name="basic_report",
        description="基础分析报告",
        category="report",
        base_cost=5,
        min_cost=5,
        max_cost=20,
    )

    # 创建高级报告功能成本
    advanced_report = models.FeatureCost(
        feature_name="advanced_report",
        description="高级详细报告",
        category="report",
        base_cost=15,
        min_cost=15,
        max_cost=50,
    )

    # 创建API分析功能成本
    api_analysis = models.FeatureCost(
        feature_name="api_analysis",
        description="API分析调用",
        category="api",
        base_cost=15,
        unit_type="file_size",
        unit_cost=0.2,
        min_cost=15,
        max_cost=150,
    )

    # 创建API比较功能成本
    api_comparison = models.FeatureCost(
        feature_name="api_comparison",
        description="API比较调用",
        category="api",
        base_cost=20,
        unit_type="file_size",
        unit_cost=0.25,
        min_cost=20,
        max_cost=200,
    )

    # 添加到数据库
    db.add_all(
        [
            basic_analysis,
            advanced_flow,
            malware_detection,
            basic_comparison,
            advanced_binary_diff,
            basic_report,
            advanced_report,
            api_analysis,
            api_comparison,
        ]
    )

    # 创建引擎成本
    radare2 = models.EngineCost(
        engine_name="radare2",
        description="Radare2分析引擎",
        base_cost=5,
        unit_cost=0.05,  # 每MB额外成本
    )

    angr = models.EngineCost(
        engine_name="angr", description="Angr符号执行引擎", base_cost=15, unit_cost=0.2
    )

    ghidra = models.EngineCost(
        engine_name="ghidra", description="Ghidra反编译引擎", base_cost=10, unit_cost=0.1
    )

    # 添加到数据库
    db.add_all([radare2, angr, ghidra])

    # 提交更改
    db.commit()

    logger.info("已创建初始功能成本配置")


def create_initial_credit_prices(db: Session) -> None:
    """创建初始积分价格配置"""

    # 检查是否已存在积分价格配置
    if db.query(models.CreditPrice).count() > 0:
        logger.info("积分价格配置已存在，跳过初始化")
        return

    # 创建积分价格配置
    prices = [
        models.CreditPrice(amount=100, price=10.0),
        models.CreditPrice(amount=500, price=45.0, discount_percentage=10.0),
        models.CreditPrice(amount=1000, price=85.0, discount_percentage=15.0),
        models.CreditPrice(amount=5000, price=400.0, discount_percentage=20.0),
        models.CreditPrice(amount=10000, price=750.0, discount_percentage=25.0),
    ]

    # 添加到数据库
    db.add_all(prices)

    # 提交更改
    db.commit()

    logger.info("已创建初始积分价格配置")


def create_initial_subscription_plans(db: Session) -> None:
    """创建初始订阅计划配置"""

    # 检查是否已存在订阅计划配置
    if db.query(models.SubscriptionPlan).count() > 0:
        logger.info("订阅计划配置已存在，跳过初始化")
        return

    # 创建免费计划
    free_plan = models.SubscriptionPlan(
        name="免费计划",
        plan_type="free",
        description="基础分析功能，有限的用量",
        price_monthly=0.0,
        price_yearly=0.0,
        credits=100,
        features=json.dumps(
            {
                "max_file_size_mb": 50,
                "max_analyses_per_month": 10,
                "engines": ["radare2"],
                "advanced_features": False,
                "api_access": False,
                "priority_support": False,
            }
        ),
    )

    # 创建基础计划
    basic_plan = models.SubscriptionPlan(
        name="基础计划",
        plan_type="basic",
        description="适合个人用户的基础分析功能",
        price_monthly=99.0,
        price_yearly=990.0,
        credits=1000,
        features=json.dumps(
            {
                "max_file_size_mb": 200,
                "max_analyses_per_month": 50,
                "engines": ["radare2", "ghidra"],
                "advanced_features": False,
                "api_access": True,
                "priority_support": False,
            }
        ),
    )

    # 创建专业计划
    pro_plan = models.SubscriptionPlan(
        name="专业计划",
        plan_type="pro",
        description="适合专业用户的高级分析功能",
        price_monthly=299.0,
        price_yearly=2990.0,
        credits=5000,
        features=json.dumps(
            {
                "max_file_size_mb": 500,
                "max_analyses_per_month": 200,
                "engines": ["radare2", "ghidra", "angr"],
                "advanced_features": True,
                "api_access": True,
                "priority_support": True,
            }
        ),
    )

    # 创建企业计划
    enterprise_plan = models.SubscriptionPlan(
        name="企业计划",
        plan_type="enterprise",
        description="适合团队使用的全功能分析套件",
        price_monthly=999.0,
        price_yearly=9990.0,
        credits=20000,
        features=json.dumps(
            {
                "max_file_size_mb": 2000,
                "max_analyses_per_month": 1000,
                "engines": ["radare2", "ghidra", "angr"],
                "advanced_features": True,
                "api_access": True,
                "priority_support": True,
                "team_sharing": True,
                "custom_reports": True,
            }
        ),
    )

    # 添加到数据库
    db.add_all([free_plan, basic_plan, pro_plan, enterprise_plan])

    # 提交更改
    db.commit()

    logger.info("已创建初始订阅计划配置")
