"""
SSRF (Server-Side Request Forgery) guard for all outbound URL requests.

Blocks requests to private/internal networks and metadata endpoints.
References: Praetorian 2025 report — 38% AWS/DO key leaks via SSRF.
"""

import ipaddress
import logging
import socket
from typing import Any, Optional
from urllib.parse import urlparse


logger = logging.getLogger("sentinel.url_validator")


class SSRFError(Exception):
    """Raised when a URL targets a private/forbidden network."""

    pass


# Private and reserved IP ranges that should never be accessed via SSRF
_BLOCKED_NETWORKS = [
    ipaddress.ip_network("10.0.0.0/8"),
    ipaddress.ip_network("172.16.0.0/12"),
    ipaddress.ip_network("192.168.0.0/16"),
    ipaddress.ip_network("169.254.0.0/16"),  # Link-local / cloud metadata
    ipaddress.ip_network("127.0.0.0/8"),  # Loopback
    ipaddress.ip_network("0.0.0.0/8"),  # "This" network
    ipaddress.ip_network("100.64.0.0/10"),  # Carrier-grade NAT
    ipaddress.ip_network("198.18.0.0/15"),  # Benchmarking
    ipaddress.ip_network("::1/128"),  # IPv6 loopback
    ipaddress.ip_network("fc00::/7"),  # IPv6 ULA
    ipaddress.ip_network("fe80::/10"),  # IPv6 link-local
    ipaddress.ip_network("::ffff:127.0.0.0/104"),  # IPv4-mapped loopback
    ipaddress.ip_network("::ffff:10.0.0.0/104"),  # IPv4-mapped private
    ipaddress.ip_network("::ffff:172.16.0.0/108"),  # IPv4-mapped private
    ipaddress.ip_network("::ffff:192.168.0.0/112"),  # IPv4-mapped private
]

# Blocked hostnames
_BLOCKED_HOSTS = {
    "metadata.google.internal",
    "metadata.google.com",
    "169.254.169.254",  # AWS/GCP/Azure metadata
    "100.100.100.200",  # Alibaba Cloud metadata
    "fd00:ec2::254",  # AWS IPv6 metadata
}

# Allowed schemes
_ALLOWED_SCHEMES = {"http", "https"}


def validate_url(
    url: str,
    *,
    allow_private: bool = False,
    allowed_hosts: set[str] | None = None,
) -> str:
    """
    Validate a URL is safe for server-side requests.

    Args:
        url: The URL to validate.
        allow_private: If True, skip private network checks (for internal services).
        allowed_hosts: Optional set of explicitly allowed hostnames (bypass checks).

    Returns:
        The validated URL string.

    Raises:
        SSRFError: If the URL targets a blocked network or host.
        ValueError: If the URL is malformed.
    """
    if not url or not isinstance(url, str):
        raise ValueError("URL must be a non-empty string")

    parsed = urlparse(url)

    # Scheme check
    if parsed.scheme not in _ALLOWED_SCHEMES:
        raise SSRFError(f"Blocked scheme: {parsed.scheme!r} (allowed: {_ALLOWED_SCHEMES})")

    hostname = parsed.hostname
    if not hostname:
        raise ValueError(f"No hostname in URL: {url}")

    # Allowed hosts bypass
    if allowed_hosts and hostname in allowed_hosts:
        return url

    # Blocked hostname check
    if hostname.lower() in _BLOCKED_HOSTS:
        raise SSRFError(f"Blocked metadata/internal hostname: {hostname}")

    if allow_private:
        return url

    # DNS resolution check — resolve before connecting to prevent DNS rebinding
    try:
        addr_infos = socket.getaddrinfo(hostname, parsed.port or 443, proto=socket.IPPROTO_TCP)
    except socket.gaierror:
        # Cannot resolve — allow (external host, DNS might be down)
        logger.warning("Cannot resolve hostname %s — allowing (may fail at connect)", hostname)
        return url

    for family, _, _, _, sockaddr in addr_infos:
        ip_str = sockaddr[0]
        try:
            ip = ipaddress.ip_address(ip_str)
        except ValueError:
            continue

        for network in _BLOCKED_NETWORKS:
            if ip in network:
                raise SSRFError(f"URL {url} resolves to private IP {ip} (in {network})")

    return url


def is_safe_url(url: str, **kwargs: Any) -> bool:
    """Check if URL is safe without raising exceptions."""
    try:
        validate_url(url, **kwargs)
        return True
    except (SSRFError, ValueError):
        return False
