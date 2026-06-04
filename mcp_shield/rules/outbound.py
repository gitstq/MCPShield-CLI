"""
出站控制规则

控制MCP服务的出站网络访问，支持域名白名单/黑名单、IP范围限制、端口限制和协议限制。
"""

import re
from typing import Any, Dict, List, Optional, Set

from ..utils.helpers import (
    is_private_ip,
    is_loopback_ip,
    is_cloud_metadata_ip,
    ip_in_range,
    parse_url,
    match_wildcard,
)
from .engine import Rule, RuleResult, RuleAction, RulePriority


class OutboundRule(Rule):
    """出站控制规则。

    检查MCP请求中的出站目标，支持域名白名单/黑名单、IP范围限制、端口限制。
    """

    # 默认阻止的端口
    DEFAULT_BLOCKED_PORTS: Set[int] = {
        22, 23, 25, 53, 110, 135, 137, 138, 139,
        143, 161, 162, 179, 389, 445, 512, 513, 514,
        515, 520, 521, 1433, 1434, 1900, 2049,
        3306, 3389, 5432, 5800, 5900, 6379, 8080,
        8443, 9200, 9300, 11211, 27017, 27018,
    }

    # 默认允许的端口
    DEFAULT_ALLOWED_PORTS: Set[int] = {
        80, 443,
    }

    # 默认阻止的协议
    DEFAULT_BLOCKED_SCHEMES: Set[str] = {
        "ftp", "sftp", "telnet", "gopher", "dict",
        "ldap", "file", "data", "jar",
    }

    def __init__(
        self,
        rule_id: str = "outbound-default",
        name: str = "出站控制规则",
        description: str = "控制MCP服务的出站网络访问",
        priority: RulePriority = RulePriority.HIGH,
        action: RuleAction = RuleAction.BLOCK,
        enabled: bool = True,
        blocked_ports: Optional[Set[int]] = None,
        allowed_ports: Optional[Set[int]] = None,
        blocked_schemes: Optional[Set[str]] = None,
        domain_whitelist: Optional[List[str]] = None,
        domain_blacklist: Optional[List[str]] = None,
        blocked_ip_ranges: Optional[List[str]] = None,
        allow_private_ip: bool = False,
    ) -> None:
        """初始化出站控制规则。

        Args:
            rule_id: 规则ID
            name: 规则名称
            description: 规则描述
            priority: 优先级
            action: 触发动作
            enabled: 是否启用
            blocked_ports: 阻断端口集合
            allowed_ports: 允许端口集合
            blocked_schemes: 阻断协议集合
            domain_whitelist: 域名白名单
            domain_blacklist: 域名黑名单
            blocked_ip_ranges: 阻断IP范围列表
            allow_private_ip: 是否允许内网IP
        """
        super().__init__(rule_id, name, description, priority, action, enabled)
        self.blocked_ports = blocked_ports or self.DEFAULT_BLOCKED_PORTS
        self.allowed_ports = allowed_ports or self.DEFAULT_ALLOWED_PORTS
        self.blocked_schemes = blocked_schemes or self.DEFAULT_BLOCKED_SCHEMES
        self.domain_whitelist = set(d.lower() for d in (domain_whitelist or []))
        self.domain_blacklist = set(d.lower() for d in (domain_blacklist or []))
        self.blocked_ip_ranges = blocked_ip_ranges or []
        self.allow_private_ip = allow_private_ip

    def evaluate(self, context: Dict[str, Any]) -> Optional[RuleResult]:
        """评估出站请求。

        Args:
            context: 包含 'url' 或 'hostname'/'port' 的上下文

        Returns:
            RuleResult如果规则匹配
        """
        url = context.get("url", "")
        hostname = context.get("hostname", "")
        port = context.get("port")
        scheme = context.get("scheme", "")

        # 如果提供了URL，从中解析信息
        if url:
            url_info = parse_url(url)
            hostname = url_info["hostname"]
            port = url_info["port"]
            scheme = url_info["scheme"]

        if not hostname:
            return None

        # 1. 检查协议
        scheme_check = self._check_scheme(scheme)
        if scheme_check:
            return scheme_check

        # 2. 检查IP地址
        ip_check = self._check_ip(hostname)
        if ip_check:
            return ip_check

        # 3. 检查域名黑名单
        domain_check = self._check_domain_blacklist(hostname)
        if domain_check:
            return domain_check

        # 4. 检查域名白名单
        if self.domain_whitelist:
            whitelist_check = self._check_domain_whitelist(hostname)
            if whitelist_check:
                return whitelist_check

        # 5. 检查端口
        if port is not None:
            port_check = self._check_port(int(port))
            if port_check:
                return port_check

        return None

    def _check_scheme(self, scheme: str) -> Optional[RuleResult]:
        """检查协议是否被阻断。"""
        if scheme.lower() in self.blocked_schemes:
            return RuleResult(
                rule_id=self.rule_id,
                rule_name=self.name,
                matched=True,
                action=self.action,
                severity="high",
                message=f"协议 '{scheme}' 被阻断",
                details={"check_type": "scheme", "scheme": scheme},
            )
        return None

    def _check_ip(self, hostname: str) -> Optional[RuleResult]:
        """检查IP地址是否被阻断。"""
        # 检查云元数据
        if is_cloud_metadata_ip(hostname):
            return RuleResult(
                rule_id=self.rule_id,
                rule_name=self.name,
                matched=True,
                action=self.action,
                severity="critical",
                message=f"云元数据端点访问被阻断: {hostname}",
                details={"check_type": "cloud_metadata", "hostname": hostname},
            )

        # 检查内网IP
        if is_private_ip(hostname) and not self.allow_private_ip:
            return RuleResult(
                rule_id=self.rule_id,
                rule_name=self.name,
                matched=True,
                action=self.action,
                severity="high",
                message=f"内网地址访问被阻断: {hostname}",
                details={"check_type": "private_ip", "hostname": hostname},
            )

        # 检查回环地址
        if is_loopback_ip(hostname):
            return RuleResult(
                rule_id=self.rule_id,
                rule_name=self.name,
                matched=True,
                action=self.action,
                severity="high",
                message=f"回环地址访问被阻断: {hostname}",
                details={"check_type": "loopback", "hostname": hostname},
            )

        # 检查自定义IP范围
        for cidr in self.blocked_ip_ranges:
            if ip_in_range(hostname, cidr):
                return RuleResult(
                    rule_id=self.rule_id,
                    rule_name=self.name,
                    matched=True,
                    action=self.action,
                    severity="high",
                    message=f"IP在阻断范围内: {hostname} ({cidr})",
                    details={"check_type": "ip_range", "hostname": hostname, "cidr": cidr},
                )

        return None

    def _check_domain_blacklist(self, hostname: str) -> Optional[RuleResult]:
        """检查域名是否在黑名单中。"""
        hostname_lower = hostname.lower()
        for pattern in self.domain_blacklist:
            if match_wildcard(pattern, hostname_lower):
                return RuleResult(
                    rule_id=self.rule_id,
                    rule_name=self.name,
                    matched=True,
                    action=self.action,
                    severity="high",
                    message=f"域名在黑名单中: {hostname} (匹配: {pattern})",
                    details={"check_type": "domain_blacklist", "hostname": hostname, "pattern": pattern},
                )
        return None

    def _check_domain_whitelist(self, hostname: str) -> Optional[RuleResult]:
        """检查域名是否在白名单中。"""
        hostname_lower = hostname.lower()
        for pattern in self.domain_whitelist:
            if match_wildcard(pattern, hostname_lower):
                return None  # 在白名单中，不阻断

        # 不在白名单中
        return RuleResult(
            rule_id=self.rule_id,
            rule_name=self.name,
            matched=True,
            action=self.action,
            severity="medium",
            message=f"域名不在白名单中: {hostname}",
            details={"check_type": "domain_whitelist", "hostname": hostname},
        )

    def _check_port(self, port: int) -> Optional[RuleResult]:
        """检查端口是否被阻断。"""
        if port in self.blocked_ports and port not in self.allowed_ports:
            return RuleResult(
                rule_id=self.rule_id,
                rule_name=self.name,
                matched=True,
                action=self.action,
                severity="medium",
                message=f"端口被阻断: {port}",
                details={"check_type": "port", "port": port},
            )
        return None

    def to_dict(self) -> Dict[str, Any]:
        """转换为字典格式，包含配置信息。"""
        info = super().to_dict()
        info.update({
            "blocked_ports": sorted(self.blocked_ports),
            "allowed_ports": sorted(self.allowed_ports),
            "blocked_schemes": sorted(self.blocked_schemes),
            "domain_whitelist": sorted(self.domain_whitelist),
            "domain_blacklist": sorted(self.domain_blacklist),
            "blocked_ip_ranges": self.blocked_ip_ranges,
            "allow_private_ip": self.allow_private_ip,
        })
        return info
