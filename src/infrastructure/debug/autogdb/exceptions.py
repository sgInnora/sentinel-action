"""
异常类定义模块 - AutoGDB组件异常处理

此模块定义了AutoGDB组件中使用的所有自定义异常类，确保异常处理的统一性和可追踪性。
每个异常类都应包含详细的文档字符串，说明其用途和适用场景。
"""

from typing import Any, Optional


class AutoGDBBaseException(Exception):
    """AutoGDB所有异常的基类

    所有AutoGDB组件中的自定义异常都应继承自此基类，以便于统一异常处理和日志记录。

    Attributes:
        message (str): 异常的详细描述信息
        code (int, optional): 异常的错误代码，默认为None
        cause (Exception, optional): 导致此异常的原始异常，用于异常链，默认为None
    """

    def __init__(
        self, message: Any, code: Optional[Any] = None, cause: Optional[Any] = None
    ) -> None:
        """初始化基本异常

        Args:
            message (str): 异常的详细描述信息
            code (int, optional): 异常的错误代码，默认为None
            cause (Exception, optional): 导致此异常的原始异常，用于异常链，默认为None
        """
        self.message = message
        self.code = code
        self.cause = cause

        # 构建完整的错误消息，包括错误代码（如果有）
        full_message = message
        if code is not None:
            full_message = f"[错误码: {code}] {message}"

        # 初始化标准异常
        super().__init__(full_message)


class EnvironmentException(AutoGDBBaseException):
    """环境和配置相关异常

    当AutoGDB运行环境配置有问题时抛出，包括但不限于：
    - 找不到必要的工具（GDB, ADB等）
    - 缺少必要的权限访问文件或目录
    - 配置文件错误或缺失
    - 系统环境变量设置不正确
    - 依赖库缺失或版本不兼容
    """

    pass


class ConnectionException(AutoGDBBaseException):
    """网络连接异常

    当AutoGDB尝试建立网络连接或通信时遇到问题抛出，包括但不限于：
    - 连接AutoGDB服务器超时
    - 端口被占用导致服务器无法启动
    - 连接被拒绝
    - 网络数据传输中断
    - WebSocket或HTTP请求失败
    """

    pass


class ProcessException(AutoGDBBaseException):
    """进程与资源管理异常

    当AutoGDB管理进程或资源时遇到问题抛出，包括但不限于：
    - 无法启动GDB或AutoGDB服务器进程
    - 进程意外终止
    - 子进程返回错误码
    - 资源释放或清理失败
    - 进程间通信失败
    """

    pass


class DataProcessingException(AutoGDBBaseException):
    """数据处理异常

    当AutoGDB处理数据时遇到问题抛出，包括但不限于：
    - 解析GDB输出或JSON数据出错
    - 读写日志文件或结果数据失败
    - 数据格式转换错误
    - 数据验证失败
    - 内存映射分析错误
    """

    pass


class AndroidException(AutoGDBBaseException):
    """Android特定异常

    当AutoGDB处理Android相关操作时遇到问题抛出，包括但不限于：
    - 找不到Android设备
    - 无法安装或启动APK
    - 无法附加GDB到Android进程
    - ADB命令执行失败
    - Android权限问题
    """

    pass


class AIAnalysisException(AutoGDBBaseException):
    """AI分析异常

    当AutoGDB执行AI辅助分析时遇到问题抛出，包括但不限于：
    - AI模型加载失败
    - 推理过程出错
    - 分析结果验证失败
    - AI服务不可用
    - 分析超时
    """

    pass


class ResourceException(AutoGDBBaseException):
    """资源管理异常

    当AutoGDB尝试管理或访问资源时遇到问题抛出，包括但不限于：
    - 无法获取资源锁
    - 资源锁超时
    - 资源已被其他进程占用
    - 资源不可用或状态不正确
    - 资源依赖冲突

    此异常类主要用于与AsyncResourceManager集成，处理资源锁定和释放过程中
    可能出现的问题。详细信息请参考README_ASYNC_RESOURCE_MANAGER.md。

    更新 (2025-04-06): 增加了对资源锁定机制的支持
    """

    pass


class TimeoutException(AutoGDBBaseException):
    """超时异常

    当AutoGDB操作超过预定时间限制时抛出，包括但不限于：
    - 连接超时
    - 命令执行超时
    - 等待服务器启动超时
    - 等待分析结果超时
    - 资源获取超时

    这个异常类通常用于控制长时间运行的操作，确保它们不会无限期阻塞程序执行。
    超时阈值通常可以通过配置文件或参数指定。

    更新 (2025-04-06): 添加此类以支持AutoGDB引擎的超时处理
    """

    pass
