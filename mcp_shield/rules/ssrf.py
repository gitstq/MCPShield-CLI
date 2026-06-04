"""
SSRF防护规则

检测和阻止SSRF（服务器端请求伪造）攻击，包括内网IP检测、云元数据端点拦截、
DNS重绑定检测和URL解析规范化。
"""

import re
import ipaddress
from typing import Any, Dict, List, Optional, Set, Tuple
from urllib.parse import urlparse

from ..utils.helpers import (
    is_private_ip,
    is_loopback_ip,
    is_cloud_metadata_ip,
    ip_in_range,
    parse_url,
    normalize_url,
    resolve_hostname,
)
from .engine import Rule, RuleResult, RuleAction, RulePriority


class SSRFRule(Rule):
    """SSRF防护规则。

    检测MCP请求中的SSRF攻击向量，包括内网IP、云元数据端点、DNS重绑定等。
    """

    # 已知的SSRF利用向量
    SSRF_VECTORS: Dict[str, List[str]] = {
        "cloud_metadata": [
            "169.254.169.254",
            "169.254.169.253",
            "169.254.170.2",
            "100.100.100.200",
            "metadata.google.internal",
            "metadata.goog",
        ],
        "dns_rebinding": [
            "127.0.0.1",
            "0.0.0.0",
            "0177.0.0.1",      # 八进制
            "0x7f000001",       # 十六进制
            "2130706433",       # 十进制
            "0",                # 特殊值
            "localhost",
            "[::1]",            # IPv6回环
        ],
        "private_networks": [
            "10.0.0.0",
            "172.16.0.0",
            "192.168.0.0",
            "192.168.1.1",
        ],
    }

    # 绕过技术模式
    BYPASS_PATTERNS: List[str] = [
        r"@10\.",               # URL认证绕过: http://attacker@10.0.0.1
        r"@172\.(1[6-9]|2\d|3[01])\.",
        r"@192\.168\.",
        r"@127\.",
        r"@169\.254\.",
        r"@0\.0\.0\.0",
        r"@",                    # 通用URL认证绕过
        r"\\x",                  # 十六进制编码
        r"\\u",                  # Unicode编码
        r"%0[0-9a-f]",           # URL编码
        r"%[12][0-9a-f]",        # URL编码
    ]

    # 特殊URL协议
    DANGEROUS_SCHEMES: Set[str] = {
        "file", "gopher", "dict", "ldap", "ldaps",
        "tftp", "sftp", "ftp", "jar", "netdoc",
        "data", "javascript", "vbscript",
    }

    def __init__(
        self,
        rule_id: str = "ssrf-default",
        name: str = "SSRF防护规则",
        description: str = "检测和阻止SSRF攻击",
        priority: RulePriority = RulePriority.CRITICAL,
        action: RuleAction = RuleAction.BLOCK,
        enabled: bool = True,
        allow_private: bool = False,
        allow_metadata: bool = False,
        allow_loopback: bool = False,
        custom_blocked_hosts: Optional[List[str]] = None,
        custom_blocked_ranges: Optional[List[str]] = None,
    ) -> None:
        """初始化SSRF防护规则。

        Args:
            rule_id: 规则ID
            name: 规则名称
            description: 规则描述
            priority: 优先级
            action: 触发动作
            enabled: 是否启用
            allow_private: 是否允许内网地址
            allow_metadata: 是否允许云元数据端点
            allow_loopback: 是否允许回环地址
            custom_blocked_hosts: 自定义阻断主机列表
            custom_blocked_ranges: 自定义阻断IP范围
        """
        super().__init__(rule_id, name, description, priority, action, enabled)
        self.allow_private = allow_private
        self.allow_metadata = allow_metadata
        self.allow_loopback = allow_loopback
        self.custom_blocked_hosts = set(custom_blocked_hosts or [])
        self.custom_blocked_ranges = custom_blocked_ranges or []

        # 编译绕过模式
        self._bypass_patterns: List[re.Pattern] = []
        for pattern in self.BYPASS_PATTERNS:
            try:
                self._bypass_patterns.append(re.compile(pattern, re.IGNORECASE))
            except re.error:
                continue

    def evaluate(self, context: Dict[str, Any]) -> Optional[RuleResult]:
        """评估SSRF风险。

        Args:
            context: 包含 'url' 或 'hostname' 的上下文

        Returns:
            RuleResult如果检测到SSRF风险
        """
        url = context.get("url", "")
        hostname = context.get("hostname", "")

        if not url and not hostname:
            return None

        # 如果提供了URL，从中解析信息
        if url:
            url_info = parse_url(url)
            hostname = url_info["hostname"]
            scheme = url_info["scheme"]

        # 1. 检查URL协议
        if url:
            scheme_check = self._check_scheme(url)
            if scheme_check:
                return scheme_check

        # 2. 检查绕过技术
        if url:
            bypass_check = self._check_bypass(url)
            if bypass_check:
                return bypass_check

        # 3. 检查云元数据端点
        metadata_check = self._check_metadata(hostname)
        if metadata_check:
            return metadata_check

        # 4. 检查DNS重绑定
        rebind_check = self._check_dns_rebinding(hostname)
        if rebind_check:
            return rebind_check

        # 5. 检查内网地址
        private_check = self._check_private_ip(hostname)
        if private_check:
            return private_check

        # 6. 检查回环地址
        loopback_check = self._check_loopback(hostname)
        if loopback_check:
            return loopback_check

        # 7. 检查自定义阻断列表
        custom_check = self._check_custom(hostname)
        if custom_check:
            return custom_check

        # 8. DNS解析检查（如果hostname不是IP）
        if hostname and not self._is_ip_address(hostname):
            dns_check = self._check_dns_resolution(hostname)
            if dns_check:
                return dns_check

        return None

    def _check_scheme(self, url: str) -> Optional[RuleResult]:
        """检查URL协议是否危险。"""
        parsed = urlparse(url)
        scheme = parsed.scheme.lower()
        if scheme in self.DANGEROUS_SCHEMES:
            return RuleResult(
                rule_id=self.rule_id,
                rule_name=self.name,
                matched=True,
                action=self.action,
                severity="critical",
                message=f"危险协议 '{scheme}' 可能导致SSRF攻击",
                details={
                    "check_type": "dangerous_scheme",
                    "scheme": scheme,
                    "url": url,
                },
            )
        return None

    def _check_bypass(self, url: str) -> Optional[RuleResult]:
        """检查SSRF绕过技术。"""
        for pattern in self._bypass_patterns:
            match = pattern.search(url)
            if match:
                return RuleResult(
                    rule_id=self.rule_id,
                    rule_name=self.name,
                    matched=True,
                    action=self.action,
                    severity="high",
                    message=f"检测到SSRF绕过技术: {match.group()[:50]}",
                    details={
                        "check_type": "bypass_technique",
                        "match": match.group()[:100],
                        "url": url,
                    },
                )
        return None

    def _check_metadata(self, hostname: str) -> Optional[RuleResult]:
        """检查云元数据端点。"""
        if self.allow_metadata:
            return None

        # 直接匹配
        if is_cloud_metadata_ip(hostname):
            return RuleResult(
                rule_id=self.rule_id,
                rule_name=self.name,
                matched=True,
                action=self.action,
                severity="critical",
                message=f"云元数据端点访问: {hostname}",
                details={
                    "check_type": "cloud_metadata",
                    "hostname": hostname,
                },
            )

        # 主机名匹配
        for metadata_host in self.SSRF_VECTORS["cloud_metadata"]:
            if hostname.lower() == metadata_host.lower():
                return RuleResult(
                    rule_id=self.rule_id,
                    rule_name=self.name,
                    matched=True,
                    action=self.action,
                    severity="critical",
                    message=f"云元数据端点访问: {hostname}",
                    details={
                        "check_type": "cloud_metadata_hostname",
                        "hostname": hostname,
                    },
                )

        return None

    def _check_dns_rebinding(self, hostname: str) -> Optional[RuleResult]:
        """检查DNS重绑定攻击。"""
        for vector in self.SSRF_VECTORS["dns_rebinding"]:
            if hostname.lower() == vector.lower():
                return RuleResult(
                    rule_id=self.rule_id,
                    rule_name=self.name,
                    matched=True,
                    action=self.action,
                    severity="high",
                    message=f"可能的DNS重绑定攻击: {hostname}",
                    details={
                        "check_type": "dns_rebinding",
                        "hostname": hostname,
                    },
                )

        # 检查IP的各种表示形式
        normalized = self._normalize_ip_representation(hostname)
        if normalized and is_loopback_ip(normalized):
            return RuleResult(
                rule_id=self.rule_id,
                rule_name=self.name,
                matched=True,
                action=self.action,
                severity="high",
                message=f"IP地址伪装为回环地址: {hostname} -> {normalized}",
                details={
                    "check_type": "ip_disguise",
                    "original": hostname,
                    "normalized": normalized,
                },
            )

        return None

    def _check_private_ip(self, hostname: str) -> Optional[RuleResult]:
        """检查内网IP访问。"""
        if self.allow_private:
            return None

        if is_private_ip(hostname):
            return RuleResult(
                rule_id=self.rule_id,
                rule_name=self.name,
                matched=True,
                action=self.action,
                severity="high",
                message=f"内网地址访问: {hostname}",
                details={
                    "check_type": "private_ip",
                    "hostname": hostname,
                },
            )
        return None

    def _check_loopback(self, hostname: str) -> Optional[RuleResult]:
        """检查回环地址访问。"""
        if self.allow_loopback:
            return None

        if is_loopback_ip(hostname):
            return RuleResult(
                rule_id=self.rule_id,
                rule_name=self.name,
                matched=True,
                action=self.action,
                severity="high",
                message=f"回环地址访问: {hostname}",
                details={
                    "check_type": "loopback",
                    "hostname": hostname,
                },
            )
        return None

    def _check_custom(self, hostname: str) -> Optional[RuleResult]:
        """检查自定义阻断列表。"""
        if hostname.lower() in self.custom_blocked_hosts:
            return RuleResult(
                rule_id=self.rule_id,
                rule_name=self.name,
                matched=True,
                action=self.action,
                severity="high",
                message=f"主机在自定义阻断列表中: {hostname}",
                details={
                    "check_type": "custom_blocked",
                    "hostname": hostname,
                },
            )

        for cidr in self.custom_blocked_ranges:
            if ip_in_range(hostname, cidr):
                return RuleResult(
                    rule_id=self.rule_id,
                    rule_name=self.name,
                    matched=True,
                    action=self.action,
                    severity="high",
                    message=f"IP在自定义阻断范围中: {hostname} ({cidr})",
                    details={
                        "check_type": "custom_range",
                        "hostname": hostname,
                        "cidr": cidr,
                    },
                )

        return None

    def _check_dns_resolution(self, hostname: str) -> Optional[RuleResult]:
        """通过DNS解析检查最终IP地址。"""
        resolved_ip = resolve_hostname(hostname)
        if resolved_ip:
            # 检查解析后的IP
            if not self.allow_private and is_private_ip(resolved_ip):
                return RuleResult(
                    rule_id=self.rule_id,
                    rule_name=self.name,
                    matched=True,
                    action=self.action,
                    severity="high",
                    message=f"DNS解析指向内网地址: {hostname} -> {resolved_ip}",
                    details={
                        "check_type": "dns_resolution_private",
                        "hostname": hostname,
                        "resolved_ip": resolved_ip,
                    },
                )
            if not self.allow_metadata and is_cloud_metadata_ip(resolved_ip):
                return RuleResult(
                    rule_id=self.rule_id,
                    rule_name=self.name,
                    matched=True,
                    action=self.action,
                    severity="critical",
                    message=f"DNS解析指向云元数据: {hostname} -> {resolved_ip}",
                    details={
                        "check_type": "dns_resolution_metadata",
                        "hostname": hostname,
                        "resolved_ip": resolved_ip,
                    },
                )
        return None

    def _is_ip_address(self, hostname: str) -> bool:
        """判断字符串是否为IP地址。"""
        try:
            ipaddress.ip_address(hostname.strip())
            return True
        except ValueError:
            return False

    def _normalize_ip_representation(self, hostname: str) -> Optional[str]:
        """尝试将各种IP表示形式规范化。"""
        # 十进制IP
        try:
            num = int(hostname)
            if 0 <= num <= 0xFFFFFFFF:
                return str(ipaddress.ip_address(num))
        except (ValueError, OverflowError):
            pass

        # 八进制IP
        try:
            parts = hostname.split(".")
            if len(parts) == 4:
                octal_parts = []
                for part in parts:
                    try:
                        octal_parts.append(str(int(part, 8)))
                    except ValueError:
                        break
                if len(octal_parts) == 4:
                    return ".".join(octal_parts)
        except (ValueError, OverflowError):
            pass

        # 十六进制IP
        try:
            parts = hostname.split(".")
            if len(parts) == 4:
                hex_parts = []
                for part in parts:
                    try:
                        hex_parts.append(str(int(part, 16)))
                    except ValueError:
                        break
                if len(hex_parts) == 4:
                    return ".".join(hex_parts)
        except (ValueError, OverflowError):
            pass

        return None

    def to_dict(self) -> Dict[str, Any]:
        """转换为字典格式。"""
        info = super().to_dict()
        info.update({
            "allow_private": self.allow_private,
            "allow_metadata": self.allow_metadata,
            "allow_loopback": self.allow_loopback,
            "custom_blocked_hosts": sorted(self.custom_blocked_hosts),
            "custom_blocked_ranges": self.custom_blocked_ranges,
        })
        return info
