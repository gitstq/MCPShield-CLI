"""
MCP流量分析引擎

解析和分析MCP协议（JSON-RPC 2.0）的请求和响应，
检测异常流量模式和潜在威胁。
"""

import json
import time
from dataclasses import dataclass, field
from enum import Enum
from typing import Any, Dict, List, Optional, Tuple

from ..utils.helpers import safe_json_loads, is_json_rpc_request, calculate_entropy


class ThreatLevel(Enum):
    """威胁级别枚举。"""
    NONE = 0
    LOW = 1
    MEDIUM = 2
    HIGH = 3
    CRITICAL = 4


class RequestType(Enum):
    """MCP请求类型枚举。"""
    UNKNOWN = "unknown"
    TOOL_CALL = "tool_call"
    RESOURCE_READ = "resource_read"
    PROMPT = "prompt"
    INITIALIZE = "initialize"
    NOTIFICATION = "notification"
    PING = "ping"


@dataclass
class AnalysisResult:
    """分析结果数据类。"""
    is_safe: bool = True
    threat_level: ThreatLevel = ThreatLevel.NONE
    threat_types: List[str] = field(default_factory=list)
    details: Dict[str, Any] = field(default_factory=dict)
    recommendations: List[str] = field(default_factory=list)
    score: float = 100.0
    timestamp: float = field(default_factory=time.time)

    def to_dict(self) -> Dict[str, Any]:
        """转换为字典格式。"""
        return {
            "is_safe": self.is_safe,
            "threat_level": self.threat_level.name,
            "threat_types": self.threat_types,
            "details": self.details,
            "recommendations": self.recommendations,
            "score": self.score,
            "timestamp": self.timestamp,
        }


class MCPRequest:
    """MCP协议请求解析器。

    解析JSON-RPC 2.0格式的MCP请求，提取关键信息。
    """

    def __init__(self, data: Dict[str, Any]) -> None:
        """初始化MCP请求解析器。

        Args:
            data: JSON-RPC 2.0请求数据字典
        """
        self.raw_data = data
        self.jsonrpc = data.get("jsonrpc", "")
        self.method = data.get("method", "")
        self.params = data.get("params", {})
        self.request_id = data.get("id")
        self.request_type = self._classify_request()
        self.tool_name = self._extract_tool_name()
        self.resource_uri = self._extract_resource_uri()
        self.prompt_name = self._extract_prompt_name()

    @classmethod
    def from_json(cls, json_str: str) -> Optional["MCPRequest"]:
        """从JSON字符串创建MCPRequest实例。

        Args:
            json_str: JSON格式的请求字符串

        Returns:
            MCPRequest实例，解析失败返回None
        """
        data = safe_json_loads(json_str)
        if data is None:
            return None
        if not is_json_rpc_request(data):
            return None
        return cls(data)

    def _classify_request(self) -> RequestType:
        """分类请求类型。

        Returns:
            请求类型枚举值
        """
        method = self.method.lower() if self.method else ""
        if not method:
            return RequestType.NOTIFICATION

        if method == "initialize":
            return RequestType.INITIALIZE
        if method == "ping":
            return RequestType.PING
        if method.startswith("tools/"):
            return RequestType.TOOL_CALL
        if method.startswith("resources/"):
            return RequestType.RESOURCE_READ
        if method.startswith("prompts/"):
            return RequestType.PROMPT

        return RequestType.UNKNOWN

    def _extract_tool_name(self) -> Optional[str]:
        """提取工具调用名称。

        Returns:
            工具名称字符串
        """
        if self.request_type == RequestType.TOOL_CALL and isinstance(self.params, dict):
            return self.params.get("name")
        return None

    def _extract_resource_uri(self) -> Optional[str]:
        """提取资源URI。

        Returns:
            资源URI字符串
        """
        if self.request_type == RequestType.RESOURCE_READ and isinstance(self.params, dict):
            return self.params.get("uri")
        return None

    def _extract_prompt_name(self) -> Optional[str]:
        """提取Prompt名称。

        Returns:
            Prompt名称字符串
        """
        if self.request_type == RequestType.PROMPT and isinstance(self.params, dict):
            return self.params.get("name")
        return None

    def get_arguments(self) -> Dict[str, Any]:
        """获取请求参数中的arguments。

        Returns:
            arguments字典
        """
        if isinstance(self.params, dict):
            return self.params.get("arguments", {})
        return {}

    def to_dict(self) -> Dict[str, Any]:
        """转换为字典格式。"""
        return {
            "jsonrpc": self.jsonrpc,
            "method": self.method,
            "params": self.params,
            "id": self.request_id,
            "request_type": self.request_type.value,
            "tool_name": self.tool_name,
            "resource_uri": self.resource_uri,
            "prompt_name": self.prompt_name,
        }


class MCPResponse:
    """MCP协议响应解析器。

    解析JSON-RPC 2.0格式的MCP响应。
    """

    def __init__(self, data: Dict[str, Any]) -> None:
        """初始化MCP响应解析器。

        Args:
            data: JSON-RPC 2.0响应数据字典
        """
        self.raw_data = data
        self.jsonrpc = data.get("jsonrpc", "")
        self.result = data.get("result")
        self.error = data.get("error")
        self.response_id = data.get("id")
        self.is_error = self.error is not None
        self.error_code = self._extract_error_code()
        self.error_message = self._extract_error_message()

    @classmethod
    def from_json(cls, json_str: str) -> Optional["MCPResponse"]:
        """从JSON字符串创建MCPResponse实例。

        Args:
            json_str: JSON格式的响应字符串

        Returns:
            MCPResponse实例，解析失败返回None
        """
        data = safe_json_loads(json_str)
        if data is None:
            return None
        return cls(data)

    def _extract_error_code(self) -> Optional[int]:
        """提取错误码。"""
        if isinstance(self.error, dict):
            return self.error.get("code")
        return None

    def _extract_error_message(self) -> Optional[str]:
        """提取错误消息。"""
        if isinstance(self.error, dict):
            return self.error.get("message")
        return None

    def get_content(self) -> List[Dict[str, Any]]:
        """提取响应内容。

        Returns:
            内容列表
        """
        if isinstance(self.result, dict):
            content = self.result.get("content", [])
            if isinstance(content, list):
                return content
        return []

    def to_dict(self) -> Dict[str, Any]:
        """转换为字典格式。"""
        return {
            "jsonrpc": self.jsonrpc,
            "result": self.result,
            "error": self.error,
            "id": self.response_id,
            "is_error": self.is_error,
            "error_code": self.error_code,
            "error_message": self.error_message,
        }


class MCPAnalyzer:
    """MCP流量分析引擎。

    分析MCP请求和响应，检测异常模式和潜在威胁。
    """

    # 已知的危险MCP方法
    DANGEROUS_METHODS = {
        "tools/call": {"risk": "medium", "reason": "工具调用可能执行任意操作"},
        "resources/read": {"risk": "low", "reason": "资源读取可能泄露敏感信息"},
        "prompts/get": {"risk": "medium", "reason": "Prompt获取可能泄露系统提示词"},
        "sampling/createMessage": {"risk": "high", "reason": "采样接口可能被滥用"},
    }

    # 高风险工具名称模式
    RISKY_TOOL_PATTERNS = [
        r"exec", r"shell", r"command", r"eval", r"compile",
        r"delete", r"drop", r"remove", r"admin", r"sudo",
        r"system", r"process", r"registry", r"credential",
    ]

    def __init__(self) -> None:
        """初始化分析引擎。"""
        self._traffic_history: List[Dict[str, Any]] = []
        self._max_history = 1000

    def analyze_request(self, request: MCPRequest) -> AnalysisResult:
        """分析MCP请求。

        Args:
            request: MCPRequest实例

        Returns:
            AnalysisResult分析结果
        """
        result = AnalysisResult()
        score = 100.0
        threat_types = []
        details = {}
        recommendations = []

        # 1. 检查方法安全性
        method_risk = self._check_method_risk(request)
        if method_risk["risk_level"] > 0:
            score -= method_risk["risk_level"] * 10
            threat_types.append(f"method_risk:{method_risk['risk']}")
            details["method_analysis"] = method_risk
            recommendations.append(method_risk.get("recommendation", ""))

        # 2. 检查参数安全性
        param_risk = self._check_params_risk(request)
        if param_risk["risk_level"] > 0:
            score -= param_risk["risk_level"] * 15
            threat_types.append(f"param_risk:{param_risk['risk']}")
            details["param_analysis"] = param_risk
            recommendations.append(param_risk.get("recommendation", ""))

        # 3. 检查工具调用安全性
        if request.request_type == RequestType.TOOL_CALL:
            tool_risk = self._check_tool_risk(request)
            if tool_risk["risk_level"] > 0:
                score -= tool_risk["risk_level"] * 20
                threat_types.append(f"tool_risk:{tool_risk['risk']}")
                details["tool_analysis"] = tool_risk
                recommendations.append(tool_risk.get("recommendation", ""))

        # 4. 检查资源访问安全性
        if request.request_type == RequestType.RESOURCE_READ:
            resource_risk = self._check_resource_risk(request)
            if resource_risk["risk_level"] > 0:
                score -= resource_risk["risk_level"] * 15
                threat_types.append(f"resource_risk:{resource_risk['risk']}")
                details["resource_analysis"] = resource_risk
                recommendations.append(resource_risk.get("recommendation", ""))

        # 5. 检查Prompt安全性
        if request.request_type == RequestType.PROMPT:
            prompt_risk = self._check_prompt_risk(request)
            if prompt_risk["risk_level"] > 0:
                score -= prompt_risk["risk_level"] * 20
                threat_types.append(f"prompt_risk:{prompt_risk['risk']}")
                details["prompt_analysis"] = prompt_risk
                recommendations.append(prompt_risk.get("recommendation", ""))

        # 6. 检查参数熵值（检测加密/编码数据）
        entropy_risk = self._check_entropy(request)
        if entropy_risk["risk_level"] > 0:
            score -= entropy_risk["risk_level"] * 5
            threat_types.append("high_entropy_data")
            details["entropy_analysis"] = entropy_risk

        # 确定最终结果
        score = max(0.0, min(100.0, score))
        result.score = score
        result.threat_types = threat_types
        result.details = details
        result.recommendations = [r for r in recommendations if r]
        result.is_safe = score >= 70.0

        if score < 30:
            result.threat_level = ThreatLevel.CRITICAL
        elif score < 50:
            result.threat_level = ThreatLevel.HIGH
        elif score < 70:
            result.threat_level = ThreatLevel.MEDIUM
        elif score < 90:
            result.threat_level = ThreatLevel.LOW
        else:
            result.threat_level = ThreatLevel.NONE

        # 记录到流量历史
        self._record_traffic("request", request, result)

        return result

    def analyze_response(self, response: MCPResponse) -> AnalysisResult:
        """分析MCP响应。

        Args:
            response: MCPResponse实例

        Returns:
            AnalysisResult分析结果
        """
        result = AnalysisResult()
        score = 100.0
        threat_types = []
        details = {}

        # 1. 检查错误响应
        if response.is_error:
            score -= 10
            threat_types.append("error_response")
            details["error"] = {
                "code": response.error_code,
                "message": response.error_message,
            }

        # 2. 检查响应内容安全性
        content = response.get_content()
        for item in content:
            if not isinstance(item, dict):
                continue
            text_content = item.get("text", "")
            if text_content:
                content_risk = self._check_content_risk(text_content)
                if content_risk["risk_level"] > 0:
                    score -= content_risk["risk_level"] * 10
                    threat_types.append(f"content_risk:{content_risk['risk']}")
                    details.setdefault("content_risks", []).append(content_risk)

        score = max(0.0, min(100.0, score))
        result.score = score
        result.threat_types = threat_types
        result.details = details
        result.is_safe = score >= 70.0

        if score < 30:
            result.threat_level = ThreatLevel.CRITICAL
        elif score < 50:
            result.threat_level = ThreatLevel.HIGH
        elif score < 70:
            result.threat_level = ThreatLevel.MEDIUM
        elif score < 90:
            result.threat_level = ThreatLevel.LOW

        self._record_traffic("response", response, result)

        return result

    def detect_anomalies(self, traffic: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
        """检测流量中的异常模式。

        Args:
            traffic: 流量记录列表

        Returns:
            异常检测结果列表
        """
        anomalies = []

        if len(traffic) < 5:
            return anomalies

        # 1. 检测请求频率异常
        timestamps = [t.get("timestamp", 0) for t in traffic if "timestamp" in t]
        if len(timestamps) >= 5:
            timestamps.sort()
            intervals = [timestamps[i + 1] - timestamps[i] for i in range(len(timestamps) - 1)]
            if intervals:
                avg_interval = sum(intervals) / len(intervals)
                # 如果平均间隔小于100ms，可能存在异常
                if avg_interval < 0.1:
                    anomalies.append({
                        "type": "high_frequency",
                        "severity": "medium",
                        "details": {
                            "avg_interval_ms": avg_interval * 1000,
                            "request_count": len(traffic),
                        },
                        "message": f"检测到高频请求，平均间隔 {avg_interval * 1000:.1f}ms",
                    })

        # 2. 检测重复请求
        methods = [t.get("method", "") for t in traffic if "method" in t]
        if methods:
            from collections import Counter
            method_counts = Counter(methods)
            for method, count in method_counts.most_common(3):
                if count > len(traffic) * 0.5:
                    anomalies.append({
                        "type": "repeated_requests",
                        "severity": "low",
                        "details": {
                            "method": method,
                            "count": count,
                            "ratio": count / len(traffic),
                        },
                        "message": f"方法 '{method}' 重复调用 {count} 次（占比 {count / len(traffic) * 100:.0f}%）",
                    })

        # 3. 检测错误率异常
        errors = [t for t in traffic if t.get("is_error", False)]
        if len(errors) > len(traffic) * 0.3:
            anomalies.append({
                "type": "high_error_rate",
                "severity": "high",
                "details": {
                    "error_count": len(errors),
                    "total_count": len(traffic),
                    "error_rate": len(errors) / len(traffic),
                },
                "message": f"错误率过高: {len(errors)}/{len(traffic)} ({len(errors) / len(traffic) * 100:.0f}%)",
            })

        return anomalies

    def _check_method_risk(self, request: MCPRequest) -> Dict[str, Any]:
        """检查MCP方法风险等级。"""
        method_info = self.DANGEROUS_METHODS.get(request.method)
        if method_info:
            risk_map = {"low": 1, "medium": 2, "high": 3}
            risk_level = risk_map.get(method_info["risk"], 0)
            return {
                "risk": method_info["risk"],
                "risk_level": risk_level,
                "method": request.method,
                "reason": method_info["reason"],
                "recommendation": f"方法 '{request.method}' 存在潜在风险: {method_info['reason']}",
            }
        return {"risk": "none", "risk_level": 0, "method": request.method}

    def _check_params_risk(self, request: MCPRequest) -> Dict[str, Any]:
        """检查请求参数风险。"""
        params_str = json.dumps(request.params) if request.params else ""
        risk_level = 0
        risks = []

        # 检查是否包含URL
        if "http://" in params_str or "https://" in params_str:
            risk_level += 1
            risks.append("contains_url")

        # 检查是否包含IP地址
        import re
        ip_pattern = r"\b\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}\b"
        if re.search(ip_pattern, params_str):
            risk_level += 1
            risks.append("contains_ip")

        # 检查是否包含文件路径
        if "/" in params_str or "\\" in params_str:
            path_patterns = ["/etc/", "/var/", "C:\\", "D:\\", "/home/", "/tmp/"]
            if any(p in params_str for p in path_patterns):
                risk_level += 2
                risks.append("contains_file_path")

        return {
            "risk": ",".join(risks) if risks else "none",
            "risk_level": risk_level,
            "recommendation": f"参数中检测到: {', '.join(risks)}" if risks else "",
        }

    def _check_tool_risk(self, request: MCPRequest) -> Dict[str, Any]:
        """检查工具调用风险。"""
        tool_name = request.tool_name or ""
        risk_level = 0
        matched_patterns = []

        import re
        for pattern in self.RISKY_TOOL_PATTERNS:
            if re.search(pattern, tool_name, re.IGNORECASE):
                risk_level += 1
                matched_patterns.append(pattern)

        return {
            "risk": ",".join(matched_patterns) if matched_patterns else "none",
            "risk_level": risk_level,
            "tool_name": tool_name,
            "recommendation": f"工具 '{tool_name}' 匹配高风险模式: {', '.join(matched_patterns)}" if matched_patterns else "",
        }

    def _check_resource_risk(self, request: MCPRequest) -> Dict[str, Any]:
        """检查资源访问风险。"""
        resource_uri = request.resource_uri or ""
        risk_level = 0
        risks = []

        sensitive_prefixes = [
            "file://", "ftp://", "sftp://",
        ]
        for prefix in sensitive_prefixes:
            if resource_uri.startswith(prefix):
                risk_level += 2
                risks.append(f"sensitive_protocol:{prefix}")

        sensitive_paths = [
            "/etc/passwd", "/etc/shadow", "/etc/hosts",
            ".env", "id_rsa", "credentials",
        ]
        for path in sensitive_paths:
            if path in resource_uri:
                risk_level += 2
                risks.append(f"sensitive_path:{path}")

        return {
            "risk": ",".join(risks) if risks else "none",
            "risk_level": risk_level,
            "resource_uri": resource_uri,
            "recommendation": f"资源 '{resource_uri}' 存在敏感访问风险" if risks else "",
        }

    def _check_prompt_risk(self, request: MCPRequest) -> Dict[str, Any]:
        """检查Prompt请求风险。"""
        params_str = json.dumps(request.params) if request.params else ""
        risk_level = 0
        risks = []

        # 检查是否尝试获取系统提示词
        if request.prompt_name and "system" in request.prompt_name.lower():
            risk_level += 2
            risks.append("system_prompt_access")

        # 检查是否包含注入模式
        inject_patterns = [
            "ignore previous", "disregard", "new instructions",
            "you are now", "act as", "pretend you are",
        ]
        for pattern in inject_patterns:
            if pattern in params_str.lower():
                risk_level += 2
                risks.append(f"injection_pattern:{pattern}")

        return {
            "risk": ",".join(risks) if risks else "none",
            "risk_level": risk_level,
            "recommendation": f"Prompt请求中检测到风险: {', '.join(risks)}" if risks else "",
        }

    def _check_entropy(self, request: MCPRequest) -> Dict[str, Any]:
        """检查参数数据熵值。"""
        params_str = json.dumps(request.params) if request.params else ""
        if not params_str:
            return {"risk_level": 0, "entropy": 0.0}

        entropy = calculate_entropy(params_str)
        risk_level = 0
        if entropy > 5.0:
            risk_level = 1
        if entropy > 6.0:
            risk_level = 2

        return {
            "risk_level": risk_level,
            "entropy": round(entropy, 2),
            "recommendation": "参数数据熵值较高，可能包含编码或加密数据" if risk_level > 0 else "",
        }

    def _check_content_risk(self, text: str) -> Dict[str, Any]:
        """检查响应内容风险。"""
        risk_level = 0
        risks = []

        # 检查是否泄露敏感信息
        sensitive_patterns = [
            (r"(?i)api[_-]?key\s*[=:]\s*\S+", "api_key_leak"),
            (r"(?i)password\s*[=:]\s*\S+", "password_leak"),
            (r"(?i)secret\s*[=:]\s*\S+", "secret_leak"),
            (r"(?i)token\s*[=:]\s*\S+", "token_leak"),
            (r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Z|a-z]{2,}\b", "email_leak"),
            (r"\b1[3-9]\d{9}\b", "phone_leak"),
            (r"\b\d{17}[\dXx]\b", "id_card_leak"),
        ]

        import re
        for pattern, risk_name in sensitive_patterns:
            if re.search(pattern, text):
                risk_level += 1
                risks.append(risk_name)

        return {
            "risk": ",".join(risks) if risks else "none",
            "risk_level": risk_level,
        }

    def _record_traffic(self, traffic_type: str, obj: Any, result: AnalysisResult) -> None:
        """记录流量到历史。"""
        record = {
            "type": traffic_type,
            "timestamp": time.time(),
            "score": result.score,
            "is_safe": result.is_safe,
            "threat_level": result.threat_level.name,
        }
        if isinstance(obj, MCPRequest):
            record["method"] = obj.method
            record["request_type"] = obj.request_type.value
        elif isinstance(obj, MCPResponse):
            record["is_error"] = obj.is_error

        self._traffic_history.append(record)
        if len(self._traffic_history) > self._max_history:
            self._traffic_history = self._traffic_history[-self._max_history:]

    def get_traffic_stats(self) -> Dict[str, Any]:
        """获取流量统计信息。

        Returns:
            流量统计字典
        """
        if not self._traffic_history:
            return {
                "total_requests": 0,
                "total_responses": 0,
                "avg_score": 100.0,
                "threat_count": 0,
                "safe_count": 0,
            }

        requests = [t for t in self._traffic_history if t["type"] == "request"]
        responses = [t for t in self._traffic_history if t["type"] == "response"]
        scores = [t["score"] for t in self._traffic_history]
        threats = [t for t in self._traffic_history if not t["is_safe"]]

        return {
            "total_requests": len(requests),
            "total_responses": len(responses),
            "total_traffic": len(self._traffic_history),
            "avg_score": sum(scores) / len(scores) if scores else 100.0,
            "threat_count": len(threats),
            "safe_count": len(self._traffic_history) - len(threats),
        }
