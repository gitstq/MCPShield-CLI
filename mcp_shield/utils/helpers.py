"""
辅助函数模块

提供IP地址判断、URL解析、格式化等通用工具函数。
"""

import base64
import html
import ipaddress
import json
import math
import re
import struct
import socket
import time
from typing import Optional, Tuple, Dict, Any
from urllib.parse import urlparse, urlunparse


def is_private_ip(ip_str: str) -> bool:
    """判断IP地址是否为内网地址。

    Args:
        ip_str: IP地址字符串

    Returns:
        如果是内网地址返回True
    """
    try:
        ip = ipaddress.ip_address(ip_str.strip())
        private_ranges = [
            ipaddress.ip_network("10.0.0.0/8"),
            ipaddress.ip_network("172.16.0.0/12"),
            ipaddress.ip_network("192.168.0.0/16"),
        ]
        return any(ip in network for network in private_ranges)
    except ValueError:
        return False


def is_loopback_ip(ip_str: str) -> bool:
    """判断IP地址是否为回环地址。

    Args:
        ip_str: IP地址字符串

    Returns:
        如果是回环地址返回True
    """
    try:
        ip = ipaddress.ip_address(ip_str.strip())
        return ip.is_loopback
    except ValueError:
        return False


def is_cloud_metadata_ip(ip_str: str) -> bool:
    """判断IP地址是否为云元数据端点。

    Args:
        ip_str: IP地址字符串

    Returns:
        如果是云元数据端点返回True
    """
    metadata_ips = [
        "169.254.169.254",   # AWS/GCP/Azure 元数据
        "169.254.169.253",   # GCP 元数据备用
        "169.254.170.2",     # AWS ECS 元数据
        "100.100.100.200",   # 阿里云元数据
        "fd00:ec2::254",     # AWS IPv6 元数据
    ]
    try:
        ip = ipaddress.ip_address(ip_str.strip())
        for metadata_ip in metadata_ips:
            try:
                if ip == ipaddress.ip_address(metadata_ip):
                    return True
            except ValueError:
                continue
        # 检查 169.254.0.0/16 链路本地地址段
        link_local = ipaddress.ip_network("169.254.0.0/16")
        if ip in link_local:
            return True
    except ValueError:
        pass
    return False


def ip_in_range(ip_str: str, cidr: str) -> bool:
    """判断IP地址是否在指定CIDR范围内。

    Args:
        ip_str: IP地址字符串
        cidr: CIDR格式的网络范围（如 "192.168.0.0/16"）

    Returns:
        如果在范围内返回True
    """
    try:
        ip = ipaddress.ip_address(ip_str.strip())
        network = ipaddress.ip_network(cidr.strip())
        return ip in network
    except ValueError:
        return False


def parse_url(url: str) -> Dict[str, Any]:
    """解析URL为结构化字典。

    Args:
        url: URL字符串

    Returns:
        包含URL各部分的字典
    """
    parsed = urlparse(url)
    return {
        "scheme": parsed.scheme or "http",
        "hostname": parsed.hostname or "",
        "port": parsed.port or (443 if parsed.scheme == "https" else 80),
        "path": parsed.path or "/",
        "query": parsed.query or "",
        "fragment": parsed.fragment or "",
        "username": parsed.username or "",
        "password": parsed.password or "",
        "netloc": parsed.netloc,
        "url": url,
    }


def normalize_url(url: str) -> str:
    """规范化URL，去除多余的路径和查询参数。

    Args:
        url: 原始URL

    Returns:
        规范化后的URL
    """
    parsed = urlparse(url)
    scheme = parsed.scheme or "http"
    hostname = parsed.hostname or ""
    port = parsed.port
    path = parsed.path or "/"

    # 去除末尾斜杠（根路径除外）
    if len(path) > 1 and path.endswith("/"):
        path = path.rstrip("/")

    # 构建规范化URL
    if port:
        if (scheme == "http" and port == 80) or (scheme == "https" and port == 443):
            netloc = hostname
        else:
            netloc = f"{hostname}:{port}"
    else:
        netloc = hostname

    return urlunparse((scheme, netloc, path, "", "", ""))


def resolve_hostname(hostname: str) -> Optional[str]:
    """解析主机名为IP地址。

    Args:
        hostname: 主机名

    Returns:
        IP地址字符串，解析失败返回None
    """
    try:
        return socket.gethostbyname(hostname)
    except (socket.gaierror, socket.herror, OSError):
        return None


def match_wildcard(pattern: str, text: str) -> bool:
    """通配符匹配，支持 * 和 ? 通配符。

    Args:
        pattern: 通配符模式
        text: 待匹配文本

    Returns:
        匹配成功返回True
    """
    pattern_re = re.escape(pattern)
    pattern_re = pattern_re.replace(r"\*", ".*").replace(r"\?", ".")
    pattern_re = f"^{pattern_re}$"
    return bool(re.match(pattern_re, text, re.IGNORECASE))


def format_file_size(size_bytes: int) -> str:
    """将字节数格式化为人类可读的文件大小。

    Args:
        size_bytes: 字节数

    Returns:
        格式化后的字符串（如 "1.5 MB"）
    """
    if size_bytes < 0:
        return "0 B"
    units = ["B", "KB", "MB", "GB", "TB", "PB"]
    index = 0
    size = float(size_bytes)
    while size >= 1024.0 and index < len(units) - 1:
        size /= 1024.0
        index += 1
    if index == 0:
        return f"{int(size)} {units[index]}"
    return f"{size:.1f} {units[index]}"


def format_timestamp(ts: Optional[float] = None, fmt: str = "%Y-%m-%d %H:%M:%S") -> str:
    """格式化时间戳为字符串。

    Args:
        ts: Unix时间戳，None表示当前时间
        fmt: 格式字符串

    Returns:
        格式化后的时间字符串
    """
    if ts is None:
        ts = time.time()
    return time.strftime(fmt, time.localtime(ts))


def decode_base64_safe(data: str) -> str:
    """安全地解码Base64字符串。

    Args:
        data: Base64编码的字符串

    Returns:
        解码后的字符串，解码失败返回空字符串
    """
    try:
        # 补齐padding
        padding = 4 - len(data) % 4
        if padding != 4:
            data += "=" * padding
        decoded_bytes = base64.b64decode(data)
        return decoded_bytes.decode("utf-8", errors="replace")
    except Exception:
        return ""


def decode_html_entities(text: str) -> str:
    """解码HTML实体。

    Args:
        text: 包含HTML实体的字符串

    Returns:
        解码后的字符串
    """
    return html.unescape(text)


def escape_ansi(text: str) -> str:
    """去除字符串中的ANSI转义码。

    Args:
        text: 可能包含ANSI码的字符串

    Returns:
        去除ANSI码后的纯文本
    """
    ansi_escape = re.compile(r"\033\[[0-9;]*m")
    return ansi_escape.sub("", text)


def truncate_text(text: str, max_length: int = 200, suffix: str = "...") -> str:
    """截断文本到指定长度。

    Args:
        text: 原始文本
        max_length: 最大长度
        suffix: 截断后缀

    Returns:
        截断后的文本
    """
    if len(text) <= max_length:
        return text
    return text[: max_length - len(suffix)] + suffix


def safe_json_loads(data: str) -> Optional[Dict[str, Any]]:
    """安全地解析JSON字符串。

    Args:
        data: JSON字符串

    Returns:
        解析后的字典，失败返回None
    """
    try:
        return json.loads(data)
    except (json.JSONDecodeError, TypeError, ValueError):
        return None


def calculate_entropy(data: str) -> float:
    """计算字符串的信息熵。

    Args:
        data: 输入字符串

    Returns:
        信息熵值（0-8之间）
    """
    if not data:
        return 0.0
    freq = {}
    for char in data:
        freq[char] = freq.get(char, 0) + 1
    length = len(data)
    entropy = 0.0
    for count in freq.values():
        probability = count / length
        if probability > 0:
            entropy -= probability * math.log2(probability)
    return entropy


def is_json_rpc_request(data: Dict[str, Any]) -> bool:
    """判断字典是否为有效的JSON-RPC 2.0请求。

    Args:
        data: 待检查的字典

    Returns:
        如果是有效的JSON-RPC请求返回True
    """
    if not isinstance(data, dict):
        return False
    if data.get("jsonrpc") != "2.0":
        return False
    if "method" not in data and "result" not in data and "error" not in data:
        return False
    if "id" not in data and "method" not in data:
        return False
    return True
