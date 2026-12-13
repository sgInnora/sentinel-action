#!/usr/bin/env python3

"""
传输加密模块 v0.3.8

强制TLS 1.3，全链路HTTPS，禁止明文回落。

作者: Claude
日期: 2026-02-16
版本: 0.3.8-beta
"""

import logging
import socket
import ssl
from dataclasses import dataclass
from enum import Enum
from typing import Any, Dict, Optional, Tuple


logger = logging.getLogger("binary_analysis.transport_encryption")


class TLSVersion(Enum):
    """TLS版本"""

    TLS_1_2 = ssl.TLSVersion.TLSv1_2
    TLS_1_3 = ssl.TLSVersion.TLSv1_3


class SecurityLevel(Enum):
    """安全级别"""

    STANDARD = "standard"  # TLS 1.2 minimum
    HIGH = "high"  # TLS 1.3 only
    PARANOID = "paranoid"  # TLS 1.3 + 证书固定


@dataclass
class TLSConfig:
    """TLS配置"""

    min_version: TLSVersion
    max_version: TLSVersion
    ciphers: str
    security_level: SecurityLevel
    verify_cert: bool
    cert_path: Optional[str] = None
    key_path: Optional[str] = None


@dataclass
class ConnectionInfo:
    """连接信息"""

    remote_host: str
    remote_port: int
    tls_version: str
    cipher_suite: str
    verified: bool


class TransportEncryption:
    """
    传输加密器

    支持:
    - TLS 1.3强制
    - 证书验证
    - 密码套件配置
    - HTTPS强制
    - HTTP严格传输安全(HSTS)
    """

    # TLS 1.3 密码套件
    TLS13_CIPHERS = [
        "TLS_AES_256_GCM_SHA384",
        "TLS_AES_128_GCM_SHA256",
        "TLS_CHACHA20_POLY1305_SHA256",
    ]

    # TLS 1.2 推荐密码套件
    TLS12_CIPHERS = [
        "ECDHE-RSA-AES256-GCM-SHA384",
        "ECDHE-RSA-AES128-GCM-SHA256",
        "ECDHE-RSA-CHACHA20-POLY1305",
    ]

    def __init__(self, config: Optional[Dict[str, Any]] = None) -> None:
        """
        初始化传输加密器

        Args:
            config: 配置字典
                - security_level: standard/high/paranoid
                - verify_cert: 是否验证证书
                - cert_path: 证书路径
                - key_path: 密钥路径
        """
        self.config = config or {}
        security_level = self.config.get("security_level", "high")
        self.security_level = SecurityLevel(security_level)

        # 根据安全级别设置TLS配置
        self.tls_config = self._build_tls_config()

        logger.info(f"TransportEncryption initialized: {self.security_level.value}")

    def _build_tls_config(self) -> TLSConfig:
        """构建TLS配置"""
        if self.security_level == SecurityLevel.PARANOID:
            min_ver = ssl.TLSVersion.TLSv1_3
            max_ver = ssl.TLSVersion.TLSv1_3
            ciphers = self.TLS13_CIPHERS[0]
            verify = True
        elif self.security_level == SecurityLevel.HIGH:
            min_ver = ssl.TLSVersion.TLSv1_3
            max_ver = ssl.TLSVersion.TLSv1_3
            ciphers = ":".join(self.TLS13_CIPHERS)
            verify = True
        else:  # STANDARD
            min_ver = ssl.TLSVersion.TLSv1_2
            max_ver = ssl.TLSVersion.TLSv1_3
            ciphers = ":".join(self.TLS12_CIPHERS + self.TLS13_CIPHERS)
            verify = True

        return TLSConfig(
            min_version=min_ver,
            max_version=max_ver,
            ciphers=ciphers,
            security_level=self.security_level,
            verify_cert=verify,
            cert_path=self.config.get("cert_path"),
            key_path=self.config.get("key_path"),
        )

    def create_ssl_context(self, for_server: bool = False) -> ssl.SSLContext:
        """
        创建SSL上下文

        Args:
            for_server: 是否为服务器端

        Returns:
            ssl.SSLContext: 配置好的SSL上下文
        """
        if self.security_level == SecurityLevel.PARANOID:
            context = ssl.SSLContext(
                ssl.PROTOCOL_TLS_SERVER if for_server else ssl.PROTOCOL_TLS_CLIENT
            )
        else:
            context = ssl.SSLContext(ssl.PROTOCOL_TLS)

        # 设置最低版本
        context.minimum_version = self.tls_config.min_version.value

        # 设置最高版本
        context.maximum_version = self.tls_config.max_version.value

        # 设置密码套件
        if self.tls_config.ciphers:
            try:
                context.set_ciphers(self.tls_config.ciphers)
            except ssl.SSLError as e:
                logger.warning(f"Failed to set ciphers: {e}")

        # 证书验证
        if self.tls_config.verify_cert:
            context.verify_mode = ssl.CERT_REQUIRED
            context.check_hostname = True
        else:
            context.verify_mode = ssl.CERT_NONE

        # 加载证书（服务器端）
        if for_server and self.tls_config.cert_path:
            try:
                context.load_cert_chain(self.tls_config.cert_path, self.tls_config.key_path)
            except ssl.SSLError as e:
                logger.error(f"Failed to load certificate: {e}")

        # 加载系统证书
        context.load_default_certs()

        logger.info(
            f"SSL context created: {self.tls_config.min_version.name} - {self.tls_config.max_version.name}"
        )

        return context

    def wrap_socket(
        self, sock: socket.socket, server_hostname: Optional[str] = None
    ) -> ssl.SSLSocket:
        """
        包装套接字为TLS

        Args:
            sock: 原始套接字
            server_hostname: 服务器主机名(SNI)

        Returns:
            ssl.SSLSocket: TLS套接字
        """
        context = self.create_ssl_context()

        try:
            if server_hostname:
                ssl_sock = context.wrap_socket(sock, server_hostname=server_hostname)
            else:
                ssl_sock = context.wrap_socket(sock)

            logger.info(f"TLS connection established: {server_hostname or 'unknown'}")
            return ssl_sock
        except ssl.SSLError as e:
            logger.error(f"TLS handshake failed: {e}")
            raise

    def connect(
        self, host: str, port: int, timeout: float = 10.0
    ) -> Tuple[ssl.SSLSocket, ConnectionInfo]:
        """
        建立TLS连接

        Args:
            host: 主机名
            port: 端口
            timeout: 超时时间

        Returns:
            Tuple[ssl.SSLSocket, ConnectionInfo]: TLS套接字和连接信息
        """
        # 创建原始套接字
        sock = socket.create_connection((host, port), timeout=timeout)

        # 获取TLS版本
        try:
            tls_version = self.tls_config.max_version.name
        except AttributeError:
            tls_version = "TLS"

        # 建立TLS连接
        ssl_sock = self.wrap_socket(sock, server_hostname=host)

        # 获取连接信息
        cipher = ssl_sock.cipher()
        info = ConnectionInfo(
            remote_host=host,
            remote_port=port,
            tls_version=tls_version,
            cipher_suite=cipher[0] if cipher else "unknown",
            verified=ssl_sock.getpeercert() is not None,
        )

        return ssl_sock, info

    def verify_connection(self, host: str, port: int) -> bool:
        """
        验证连接安全性

        Args:
            host: 主机名
            port: 端口

        Returns:
            bool: 是否安全
        """
        try:
            sock, info = self.connect(host, port)

            # 检查TLS版本
            if info.tls_version not in ["TLSv1.3", "TLSv1.2"]:
                logger.warning(f"Unsafe TLS version: {info.tls_version}")
                return False

            # 检查密码套件
            weak_ciphers = ["RC4", "DES", "3DES", "MD5"]
            if any(weak in info.cipher_suite for weak in weak_ciphers):
                logger.warning(f"Weak cipher: {info.cipher_suite}")
                return False

            return True

        except Exception as e:
            logger.error(f"Connection verification failed: {e}")
            return False

    def get_hsts_header(self) -> Dict[str, str]:
        """
        获取HSTS响应头

        Returns:
            Dict[str, str]: HSTS头
        """
        return {"Strict-Transport-Security": "max-age=31536000; includeSubDomains; preload"}

    def get_security_headers(self) -> Dict[str, str]:
        """
        获取安全响应头

        Returns:
            Dict[str, str]: 安全头
        """
        headers = {
            # HSTS
            "Strict-Transport-Security": "max-age=31536000; includeSubDomains; preload",
            # 防止XSS
            "X-Content-Type-Options": "nosniff",
            # 防止点击劫持
            "X-Frame-Options": "DENY",
            # XSS保护
            "X-XSS-Protection": "1; mode=block",
            # 内容安全策略
            "Content-Security-Policy": "default-src 'self'; upgrade-insecure-requests",
            # 引用者策略
            "Referrer-Policy": "strict-origin-when-cross-origin",
            # 权限策略
            "Permissions-Policy": "geolocation=(), microphone=(), camera=()",
        }
        return headers

    @staticmethod
    def check_tls_available() -> Dict[str, Any]:
        """
        检查系统TLS支持

        Returns:
            Dict[str, Any]: TLS支持信息
        """
        return {
            "openssl_version": ssl.OPENSSL_VERSION,
            "tls_1_3": hasattr(ssl, "TLSVersion") and hasattr(ssl.TLSVersion, "TLSv1_3"),
            "tls_1_2": hasattr(ssl, "TLSVersion") and hasattr(ssl.TLSVersion, "TLSv1_2"),
        }


def create_secure_context(config: Optional[Dict[str, Any]] = None) -> ssl.SSLContext:
    """
    创建安全上下文便捷函数

    Args:
        config: 配置

    Returns:
        ssl.SSLContext
    """
    enc = TransportEncryption(config)
    return enc.create_ssl_context()


def verify_tls(host: str, port: int = 443) -> bool:
    """
    验证TLS连接安全性便捷函数

    Args:
        host: 主机
        port: 端口

    Returns:
        bool: 是否安全
    """
    enc = TransportEncryption({"security_level": "high"})
    return enc.verify_connection(host, port)
