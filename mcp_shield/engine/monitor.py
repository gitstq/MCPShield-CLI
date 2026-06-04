"""
MCP实时监控引擎

提供MCP流量的实时监控功能，包括事件回调、统计收集和状态管理。
"""

import json
import time
import threading
from dataclasses import dataclass, field
from enum import Enum
from typing import Any, Callable, Dict, List, Optional

from ..utils.logger import ColorLogger
from ..utils.helpers import format_timestamp


class MonitorEventType(Enum):
    """监控事件类型枚举。"""
    REQUEST = "request"
    RESPONSE = "response"
    THREAT = "threat"
    BLOCK = "block"
    ERROR = "error"
    INFO = "info"


@dataclass
class MonitorEvent:
    """监控事件数据类。"""
    event_type: MonitorEventType
    message: str
    data: Dict[str, Any] = field(default_factory=dict)
    timestamp: float = field(default_factory=time.time)
    severity: str = "info"

    def to_dict(self) -> Dict[str, Any]:
        """转换为字典格式。"""
        return {
            "event_type": self.event_type.value,
            "message": self.message,
            "data": self.data,
            "timestamp": self.timestamp,
            "severity": self.severity,
        }


@dataclass
class MonitorStats:
    """监控统计数据类。"""
    start_time: float = field(default_factory=time.time)
    total_requests: int = 0
    total_responses: int = 0
    total_threats: int = 0
    total_blocked: int = 0
    total_errors: int = 0
    requests_per_second: float = 0.0
    avg_response_time: float = 0.0
    threat_rate: float = 0.0
    block_rate: float = 0.0
    security_score: float = 100.0
    method_counts: Dict[str, int] = field(default_factory=dict)
    threat_types: Dict[str, int] = field(default_factory=dict)
    recent_events: List[Dict[str, Any]] = field(default_factory=list)

    def to_dict(self) -> Dict[str, Any]:
        """转换为字典格式。"""
        return {
            "start_time": self.start_time,
            "uptime_seconds": time.time() - self.start_time,
            "total_requests": self.total_requests,
            "total_responses": self.total_responses,
            "total_threats": self.total_threats,
            "total_blocked": self.total_blocked,
            "total_errors": self.total_errors,
            "requests_per_second": round(self.requests_per_second, 2),
            "avg_response_time": round(self.avg_response_time, 3),
            "threat_rate": round(self.threat_rate, 4),
            "block_rate": round(self.block_rate, 4),
            "security_score": round(self.security_score, 1),
            "method_counts": self.method_counts,
            "threat_types": self.threat_types,
        }


# 事件回调类型
EventCallback = Callable[[MonitorEvent], None]


class MCPMonitor:
    """MCP实时监控引擎。

    提供MCP流量的实时监控功能，支持事件回调、统计收集。
    """

    def __init__(self, config: Optional[Dict[str, Any]] = None) -> None:
        """初始化监控引擎。

        Args:
            config: 监控配置字典
        """
        self._config = config or {}
        self._running = False
        self._lock = threading.Lock()
        self._callbacks: List[EventCallback] = []
        self._stats = MonitorStats()
        self._event_history: List[MonitorEvent] = []
        self._max_history = self._config.get("max_history", 1000)
        self._request_times: List[float] = []
        self._response_times: List[float] = []
        self._logger = ColorLogger.get_logger("mcp-shield.monitor")

    def start_monitoring(self, config: Optional[Dict[str, Any]] = None) -> None:
        """启动监控。

        Args:
            config: 可选的监控配置
        """
        if config:
            self._config.update(config)
        self._running = True
        self._stats = MonitorStats()
        self._logger.info("MCP监控引擎已启动")

    def stop_monitoring(self) -> None:
        """停止监控。"""
        self._running = False
        self._logger.info("MCP监控引擎已停止")

    def is_running(self) -> bool:
        """检查监控是否正在运行。"""
        return self._running

    def add_event_callback(self, callback: EventCallback) -> None:
        """添加事件回调函数。

        Args:
            callback: 事件回调函数
        """
        self._callbacks.append(callback)

    def remove_event_callback(self, callback: EventCallback) -> None:
        """移除事件回调函数。

        Args:
            callback: 要移除的回调函数
        """
        if callback in self._callbacks:
            self._callbacks.remove(callback)

    def record_request(self, method: str, params: Optional[Dict[str, Any]] = None) -> None:
        """记录一个MCP请求。

        Args:
            method: MCP方法名
            params: 请求参数
        """
        if not self._running:
            return

        with self._lock:
            self._stats.total_requests += 1
            self._stats.method_counts[method] = self._stats.method_counts.get(method, 0) + 1
            self._request_times.append(time.time())

            # 只保留最近1000个请求时间
            if len(self._request_times) > 1000:
                self._request_times = self._request_times[-1000:]

            self._update_rates()

        event = MonitorEvent(
            event_type=MonitorEventType.REQUEST,
            message=f"MCP请求: {method}",
            data={"method": method, "params": params or {}},
        )
        self._emit_event(event)

    def record_response(
        self,
        method: str,
        is_error: bool = False,
        response_time: Optional[float] = None,
    ) -> None:
        """记录一个MCP响应。

        Args:
            method: 对应的请求方法名
            is_error: 是否为错误响应
            response_time: 响应时间（秒）
        """
        if not self._running:
            return

        with self._lock:
            self._stats.total_responses += 1
            if is_error:
                self._stats.total_errors += 1
            if response_time is not None:
                self._response_times.append(response_time)
                if len(self._response_times) > 1000:
                    self._response_times = self._response_times[-1000:]
                # 计算平均响应时间
                if self._response_times:
                    self._stats.avg_response_time = (
                        sum(self._response_times) / len(self._response_times)
                    )

            self._update_rates()

        event = MonitorEvent(
            event_type=MonitorEventType.RESPONSE,
            message=f"MCP响应: {method}" + (" (错误)" if is_error else ""),
            data={"method": method, "is_error": is_error, "response_time": response_time},
        )
        self._emit_event(event)

    def record_threat(
        self,
        threat_type: str,
        severity: str = "medium",
        details: Optional[Dict[str, Any]] = None,
    ) -> None:
        """记录一个安全威胁。

        Args:
            threat_type: 威胁类型
            severity: 严重程度 (low/medium/high/critical)
            details: 威胁详情
        """
        if not self._running:
            return

        with self._lock:
            self._stats.total_threats += 1
            self._stats.threat_types[threat_type] = (
                self._stats.threat_types.get(threat_type, 0) + 1
            )
            self._update_rates()
            self._update_security_score()

        event = MonitorEvent(
            event_type=MonitorEventType.THREAT,
            message=f"检测到威胁: {threat_type} [{severity}]",
            data={"threat_type": threat_type, "severity": severity, "details": details or {}},
            severity=severity,
        )
        self._emit_event(event)

        self._logger.warning(f"威胁检测: {threat_type} [{severity}]")

    def record_block(
        self,
        reason: str,
        details: Optional[Dict[str, Any]] = None,
    ) -> None:
        """记录一个阻断事件。

        Args:
            reason: 阻断原因
            details: 阻断详情
        """
        if not self._running:
            return

        with self._lock:
            self._stats.total_blocked += 1
            self._update_rates()
            self._update_security_score()

        event = MonitorEvent(
            event_type=MonitorEventType.BLOCK,
            message=f"请求已阻断: {reason}",
            data={"reason": reason, "details": details or {}},
            severity="high",
        )
        self._emit_event(event)

        self._logger.error(f"请求阻断: {reason}")

    def get_stats(self) -> MonitorStats:
        """获取当前监控统计信息。

        Returns:
            MonitorStats统计信息
        """
        with self._lock:
            self._update_rates()
            return self._stats

    def get_recent_events(self, count: int = 20) -> List[Dict[str, Any]]:
        """获取最近的监控事件。

        Args:
            count: 返回的事件数量

        Returns:
            事件字典列表
        """
        with self._lock:
            events = self._event_history[-count:]
            return [e.to_dict() for e in events]

    def get_summary(self) -> str:
        """获取监控摘要文本。

        Returns:
            格式化的摘要字符串
        """
        stats = self.get_stats()
        uptime = time.time() - stats.start_time
        hours = int(uptime // 3600)
        minutes = int((uptime % 3600) // 60)
        seconds = int(uptime % 60)

        lines = [
            f"MCP监控摘要",
            f"{'=' * 40}",
            f"运行时间: {hours:02d}:{minutes:02d}:{seconds:02d}",
            f"总请求数: {stats.total_requests}",
            f"总响应数: {stats.total_responses}",
            f"威胁数量: {stats.total_threats}",
            f"阻断数量: {stats.total_blocked}",
            f"错误数量: {stats.total_errors}",
            f"请求/秒: {stats.requests_per_second:.1f}",
            f"平均响应时间: {stats.avg_response_time * 1000:.1f}ms",
            f"安全评分: {stats.security_score:.0f}/100",
        ]

        if stats.method_counts:
            lines.append(f"\n方法调用统计:")
            for method, count in sorted(stats.method_counts.items(), key=lambda x: -x[1]):
                lines.append(f"  {method}: {count}")

        if stats.threat_types:
            lines.append(f"\n威胁类型统计:")
            for t_type, count in sorted(stats.threat_types.items(), key=lambda x: -x[1]):
                lines.append(f"  {t_type}: {count}")

        return "\n".join(lines)

    def reset_stats(self) -> None:
        """重置统计信息。"""
        with self._lock:
            self._stats = MonitorStats()
            self._request_times.clear()
            self._response_times.clear()
            self._event_history.clear()

    def _emit_event(self, event: MonitorEvent) -> None:
        """发送事件到所有回调。"""
        with self._lock:
            self._event_history.append(event)
            if len(self._event_history) > self._max_history:
                self._event_history = self._event_history[-self._max_history:]

        for callback in self._callbacks:
            try:
                callback(event)
            except Exception:
                pass

    def _update_rates(self) -> None:
        """更新速率统计。"""
        elapsed = time.time() - self._stats.start_time
        if elapsed > 0:
            self._stats.requests_per_second = self._stats.total_requests / elapsed
        if self._stats.total_requests > 0:
            self._stats.threat_rate = self._stats.total_threats / self._stats.total_requests
            self._stats.block_rate = self._stats.total_blocked / self._stats.total_requests

    def _update_security_score(self) -> None:
        """更新安全评分。"""
        if self._stats.total_requests == 0:
            self._stats.security_score = 100.0
            return

        # 基于威胁率和阻断率计算安全评分
        threat_penalty = self._stats.threat_rate * 500
        block_penalty = self._stats.block_rate * 300
        error_penalty = (self._stats.total_errors / max(self._stats.total_requests, 1)) * 200

        score = 100.0 - threat_penalty - block_penalty - error_penalty
        self._stats.security_score = max(0.0, min(100.0, score))
