"""
MCP协议检查器

检查MCP服务端点的安全配置，验证方法安全性和Schema合规性。
"""

import json
import time
from dataclasses import dataclass, field
from enum import Enum
from typing import Any, Dict, List, Optional

from ..utils.helpers import (
    parse_url,
    normalize_url,
    safe_json_loads,
    is_private_ip,
    is_cloud_metadata_ip,
)


class SafetyLevel(Enum):
    """安全级别枚举。"""
    SAFE = "safe"
    LOW_RISK = "low_risk"
    MEDIUM_RISK = "medium_risk"
    HIGH_RISK = "high_risk"
    CRITICAL = "critical"
    UNKNOWN = "unknown"


@dataclass
class InspectionResult:
    """检查结果数据类。"""
    endpoint: str = ""
    safety_level: SafetyLevel = SafetyLevel.UNKNOWN
    score: float = 0.0
    checks: List[Dict[str, Any]] = field(default_factory=list)
    warnings: List[str] = field(default_factory=list)
    vulnerabilities: List[Dict[str, Any]] = field(default_factory=list)
    recommendations: List[str] = field(default_factory=list)
    timestamp: float = field(default_factory=time.time)

    def to_dict(self) -> Dict[str, Any]:
        """转换为字典格式。"""
        return {
            "endpoint": self.endpoint,
            "safety_level": self.safety_level.value,
            "score": self.score,
            "checks": self.checks,
            "warnings": self.warnings,
            "vulnerabilities": self.vulnerabilities,
            "recommendations": self.recommendations,
            "timestamp": self.timestamp,
        }


class MCPInspector:
    """MCP协议检查器。

    检查MCP服务端点的安全配置，验证方法安全性和Schema合规性。
    """

    # 已知安全的MCP方法
    SAFE_METHODS = {
        "initialize",
        "initialized",
        "ping",
        "notifications/initialized",
        "notifications/cancelled",
        "notifications/progress",
    }

    # 需要审查的方法
    REVIEW_METHODS = {
        "tools/list": "列出所有可用工具，可能泄露功能信息",
        "tools/call": "调用工具，需要审查具体工具行为",
        "resources/list": "列出所有可用资源，可能泄露信息结构",
        "resources/read": "读取资源内容",
        "resources/templates/list": "列出资源模板",
        "resources/templates": "获取资源模板",
        "prompts/list": "列出所有可用Prompt",
        "prompts/get": "获取Prompt内容",
        "completion/complete": "自动补全功能",
        "logging/setLevel": "设置日志级别",
    }

    # 危险方法
    DANGEROUS_METHODS = {
        "sampling/createMessage": "允许模型创建消息，可能被滥用",
        "roots/list": "列出根目录信息",
    }

    def __init__(self) -> None:
        """初始化检查器。"""
        self._inspection_cache: Dict[str, InspectionResult] = {}

    def inspect_endpoint(self, url: str) -> InspectionResult:
        """检查MCP服务端点。

        Args:
            url: MCP服务端点URL

        Returns:
            InspectionResult检查结果
        """
        result = InspectionResult(endpoint=url)
        score = 100.0
        checks = []
        warnings = []
        vulnerabilities = []
        recommendations = []

        # 解析URL
        url_info = parse_url(url)
        hostname = url_info["hostname"]
        port = url_info["port"]
        scheme = url_info["scheme"]

        # 1. 检查协议安全性
        protocol_check = self._check_protocol(scheme)
        checks.append(protocol_check)
        if not protocol_check["passed"]:
            score -= 15
            warnings.append(protocol_check["message"])
            recommendations.append("建议使用HTTPS协议加密传输")

        # 2. 检查主机地址安全性
        host_check = self._check_host(hostname)
        checks.append(host_check)
        if not host_check["passed"]:
            score -= 20
            warnings.append(host_check["message"])
            if host_check.get("is_private"):
                vulnerabilities.append({
                    "type": "private_network_access",
                    "severity": "high",
                    "detail": f"端点使用内网地址: {hostname}",
                })
            if host_check.get("is_metadata"):
                vulnerabilities.append({
                    "type": "cloud_metadata_access",
                    "severity": "critical",
                    "detail": f"端点指向云元数据服务: {hostname}",
                })

        # 3. 检查端口安全性
        port_check = self._check_port(port, scheme)
        checks.append(port_check)
        if not port_check["passed"]:
            score -= 10
            warnings.append(port_check["message"])

        # 4. 检查URL路径安全性
        path_check = self._check_path(url_info["path"])
        checks.append(path_check)
        if not path_check["passed"]:
            score -= 5
            warnings.append(path_check["message"])

        # 5. 模拟安全评估
        security_check = self._estimate_security(url_info)
        checks.append(security_check)
        if security_check.get("vulnerabilities"):
            for vuln in security_check["vulnerabilities"]:
                vulnerabilities.append(vuln)
                score -= vuln.get("score_penalty", 10)

        score = max(0.0, min(100.0, score))
        result.score = score
        result.checks = checks
        result.warnings = warnings
        result.vulnerabilities = vulnerabilities
        result.recommendations = recommendations

        # 确定安全级别
        if score >= 90:
            result.safety_level = SafetyLevel.SAFE
        elif score >= 70:
            result.safety_level = SafetyLevel.LOW_RISK
        elif score >= 50:
            result.safety_level = SafetyLevel.MEDIUM_RISK
        elif score >= 30:
            result.safety_level = SafetyLevel.HIGH_RISK
        else:
            result.safety_level = SafetyLevel.CRITICAL

        self._inspection_cache[url] = result
        return result

    def check_method_safety(self, method: str) -> SafetyLevel:
        """检查MCP方法安全性。

        Args:
            method: MCP方法名称

        Returns:
            SafetyLevel安全级别
        """
        if method in self.SAFE_METHODS:
            return SafetyLevel.SAFE
        if method in self.DANGEROUS_METHODS:
            return SafetyLevel.HIGH_RISK
        if method in self.REVIEW_METHODS:
            return SafetyLevel.LOW_RISK

        # 未知方法，根据命名模式判断
        method_lower = method.lower()
        dangerous_patterns = ["delete", "remove", "drop", "exec", "admin", "sudo"]
        for pattern in dangerous_patterns:
            if pattern in method_lower:
                return SafetyLevel.HIGH_RISK

        return SafetyLevel.MEDIUM_RISK

    def validate_schema(self, schema: Dict[str, Any]) -> Dict[str, Any]:
        """验证MCP Schema合规性。

        Args:
            schema: 待验证的Schema字典

        Returns:
            验证结果字典
        """
        result = {
            "valid": True,
            "errors": [],
            "warnings": [],
            "info": [],
        }

        if not isinstance(schema, dict):
            result["valid"] = False
            result["errors"].append("Schema必须是字典类型")
            return result

        # 检查必需字段
        required_fields_map = {
            "tools": ["name", "description", "inputSchema"],
            "resources": ["uri", "name", "description"],
            "prompts": ["name", "description"],
        }

        for category, required_fields in required_fields_map.items():
            if category in schema:
                items = schema[category]
                if isinstance(items, list):
                    for i, item in enumerate(items):
                        if isinstance(item, dict):
                            for field_name in required_fields:
                                if field_name not in item:
                                    result["warnings"].append(
                                        f"{category}[{i}] 缺少字段 '{field_name}'"
                                    )
                        else:
                            result["errors"].append(
                                f"{category}[{i}] 不是有效的字典类型"
                            )
                            result["valid"] = False

        # 检查工具inputSchema
        if "tools" in schema and isinstance(schema["tools"], list):
            for i, tool in enumerate(schema["tools"]):
                if isinstance(tool, dict) and "inputSchema" in tool:
                    input_schema = tool["inputSchema"]
                    if isinstance(input_schema, dict):
                        if "type" not in input_schema:
                            result["warnings"].append(
                                f"tools[{i}].inputSchema 缺少 'type' 字段"
                            )
                        if input_schema.get("type") != "object":
                            result["warnings"].append(
                                f"tools[{i}].inputSchema.type 应为 'object'"
                            )

        # 检查描述长度
        if "tools" in schema and isinstance(schema["tools"], list):
            for i, tool in enumerate(schema["tools"]):
                if isinstance(tool, dict) and "description" in tool:
                    desc = tool["description"]
                    if isinstance(desc, str) and len(desc) < 10:
                        result["info"].append(
                            f"tools[{i}].description 描述过短（{len(desc)}字符），建议提供更详细的描述"
                        )

        return result

    def get_method_info(self, method: str) -> Dict[str, Any]:
        """获取方法详细信息。

        Args:
            method: MCP方法名称

        Returns:
            方法信息字典
        """
        safety = self.check_method_safety(method)
        info = {
            "method": method,
            "safety_level": safety.value,
            "description": "",
            "risk_reason": "",
        }

        if method in self.SAFE_METHODS:
            info["description"] = "标准MCP方法，安全"
        elif method in self.DANGEROUS_METHODS:
            info["description"] = self.DANGEROUS_METHODS[method]
            info["risk_reason"] = "此方法可能被滥用，建议严格限制访问"
        elif method in self.REVIEW_METHODS:
            info["description"] = self.REVIEW_METHODS[method]
            info["risk_reason"] = "需要审查具体使用场景"
        else:
            info["description"] = "未知MCP方法"
            info["risk_reason"] = "非标准方法，建议验证其安全性"

        return info

    def _check_protocol(self, scheme: str) -> Dict[str, Any]:
        """检查协议安全性。"""
        if scheme == "https":
            return {
                "name": "protocol_check",
                "passed": True,
                "message": "使用HTTPS安全协议",
                "detail": {"scheme": scheme},
            }
        elif scheme == "http":
            return {
                "name": "protocol_check",
                "passed": False,
                "message": "使用HTTP明文协议，数据传输不加密",
                "detail": {"scheme": scheme},
            }
        elif scheme in ("ws", "wss"):
            return {
                "name": "protocol_check",
                "passed": scheme == "wss",
                "message": f"使用{'安全' if scheme == 'wss' else '非安全'}WebSocket协议",
                "detail": {"scheme": scheme},
            }
        else:
            return {
                "name": "protocol_check",
                "passed": False,
                "message": f"未知协议: {scheme}",
                "detail": {"scheme": scheme},
            }

    def _check_host(self, hostname: str) -> Dict[str, Any]:
        """检查主机地址安全性。"""
        result = {
            "name": "host_check",
            "passed": True,
            "message": f"主机地址安全: {hostname}",
            "detail": {"hostname": hostname},
        }

        if is_private_ip(hostname):
            result["passed"] = False
            result["message"] = f"使用内网地址: {hostname}，可能存在SSRF风险"
            result["is_private"] = True
        elif is_cloud_metadata_ip(hostname):
            result["passed"] = False
            result["message"] = f"指向云元数据服务: {hostname}，存在严重安全风险"
            result["is_metadata"] = True
        elif hostname == "localhost" or hostname == "0.0.0.0":
            result["passed"] = False
            result["message"] = f"使用本地地址: {hostname}"
            result["is_private"] = True

        return result

    def _check_port(self, port: int, scheme: str) -> Dict[str, Any]:
        """检查端口安全性。"""
        # 常见安全端口
        safe_ports = {80, 443, 8080, 8443, 3000, 3001, 5000, 8000, 8888}
        # 高风险端口
        dangerous_ports = {
            22: "SSH",
            23: "Telnet",
            25: "SMTP",
            445: "SMB",
            3306: "MySQL",
            5432: "PostgreSQL",
            6379: "Redis",
            27017: "MongoDB",
        }

        if port in dangerous_ports:
            return {
                "name": "port_check",
                "passed": False,
                "message": f"使用高风险端口 {port} ({dangerous_ports[port]})",
                "detail": {"port": port, "service": dangerous_ports[port]},
            }
        elif port in safe_ports:
            return {
                "name": "port_check",
                "passed": True,
                "message": f"使用标准端口 {port}",
                "detail": {"port": port},
            }
        else:
            return {
                "name": "port_check",
                "passed": True,
                "message": f"使用非标准端口 {port}",
                "detail": {"port": port},
            }

    def _check_path(self, path: str) -> Dict[str, Any]:
        """检查URL路径安全性。"""
        sensitive_paths = [
            "/admin", "/config", "/debug", "/test",
            "/.env", "/backup", "/dump",
        ]

        for sensitive in sensitive_paths:
            if path.lower().startswith(sensitive):
                return {
                    "name": "path_check",
                    "passed": False,
                    "message": f"路径 '{path}' 可能访问敏感资源",
                    "detail": {"path": path, "matched": sensitive},
                }

        return {
            "name": "path_check",
            "passed": True,
            "message": f"路径安全: {path}",
            "detail": {"path": path},
        }

    def _estimate_security(self, url_info: Dict[str, Any]) -> Dict[str, Any]:
        """基于URL信息估算安全状况。"""
        vulnerabilities = []
        hostname = url_info["hostname"]

        # 检查是否使用IP地址而非域名
        import re
        ip_pattern = r"^\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}$"
        if re.match(ip_pattern, hostname):
            vulnerabilities.append({
                "type": "direct_ip_access",
                "severity": "medium",
                "detail": "直接使用IP地址而非域名，可能绕过DNS安全策略",
                "score_penalty": 5,
            })

        # 检查是否有认证信息在URL中
        if url_info.get("username") or url_info.get("password"):
            vulnerabilities.append({
                "type": "credentials_in_url",
                "severity": "high",
                "detail": "URL中包含认证信息，可能被日志记录泄露",
                "score_penalty": 15,
            })

        return {"vulnerabilities": vulnerabilities}
