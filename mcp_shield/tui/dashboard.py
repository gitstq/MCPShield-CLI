"""
TUI仪表盘

提供终端实时安全状态仪表盘，显示请求数/秒、威胁数、阻断数、安全评分等。
使用标准输出实现跨平台兼容的简易TUI（不依赖curses）。
"""

import os
import sys
import time
import threading
from typing import Any, Dict, List, Optional

from ..utils.logger import ColorLogger
from ..utils.helpers import format_timestamp


class Dashboard:
    """TUI仪表盘。

    使用标准输出实现跨平台兼容的实时安全状态仪表盘。
    """

    # ANSI颜色代码
    COLORS = {
        "reset": "\033[0m",
        "bold": "\033[1m",
        "dim": "\033[2m",
        "red": "\033[31m",
        "green": "\033[32m",
        "yellow": "\033[33m",
        "blue": "\033[34m",
        "magenta": "\033[35m",
        "cyan": "\033[36m",
        "white": "\033[37m",
        "bg_red": "\033[41m",
        "bg_green": "\033[42m",
        "bg_yellow": "\033[43m",
        "bg_blue": "\033[44m",
    }

    # 进度条字符
    BLOCK_FULL = "\u2588"
    BLOCK_LIGHT = "\u2591"
    BLOCK_MEDIUM = "\u2592"
    BLOCK_HEAVY = "\u2593"

    def __init__(self, refresh_interval: float = 1.0) -> None:
        """初始化仪表盘。

        Args:
            refresh_interval: 刷新间隔（秒）
        """
        self._refresh_interval = refresh_interval
        self._running = False
        self._thread: Optional[threading.Thread] = None
        self._logger = ColorLogger.get_logger("mcp-shield.dashboard")
        self._stats: Dict[str, Any] = {}
        self._events: List[Dict[str, Any]] = []
        self._max_events = 8
        self._use_color = self._detect_color_support()

    def _detect_color_support(self) -> bool:
        """检测终端是否支持颜色。"""
        if os.environ.get("NO_COLOR"):
            return False
        if os.environ.get("TERM") == "dumb":
            return False
        if sys.platform == "win32":
            return os.environ.get("ANSICON") is not None or "WT_SESSION" in os.environ
        return hasattr(sys.stdout, "isatty") and sys.stdout.isatty()

    def _c(self, color: str, text: str) -> str:
        """为文本添加颜色。"""
        if not self._use_color:
            return text
        return f"{self.COLORS.get(color, '')}{text}{self.COLORS['reset']}"

    def update_stats(self, stats: Dict[str, Any]) -> None:
        """更新统计信息。

        Args:
            stats: 统计数据字典
        """
        self._stats = stats

    def add_event(self, event: Dict[str, Any]) -> None:
        """添加事件。

        Args:
            event: 事件数据字典
        """
        self._events.append(event)
        if len(self._events) > self._max_events:
            self._events = self._events[-self._max_events:]

    def start(self) -> None:
        """启动仪表盘。"""
        self._running = True
        self._thread = threading.Thread(target=self._render_loop, daemon=True)
        self._thread.start()
        self._logger.info("TUI仪表盘已启动")

    def stop(self) -> None:
        """停止仪表盘。"""
        self._running = False
        if self._thread:
            self._thread.join(timeout=2.0)
        self._clear_screen()
        self._logger.info("TUI仪表盘已停止")

    def render_once(self) -> str:
        """渲染一次仪表盘并返回字符串。

        Returns:
            仪表盘渲染结果字符串
        """
        return self._render_dashboard()

    def _render_loop(self) -> None:
        """渲染循环。"""
        while self._running:
            try:
                self._clear_screen()
                output = self._render_dashboard()
                sys.stdout.write(output)
                sys.stdout.flush()
                time.sleep(self._refresh_interval)
            except (KeyboardInterrupt, SystemExit):
                self._running = False
                break
            except Exception:
                time.sleep(0.1)

    def _clear_screen(self) -> None:
        """清屏。"""
        if self._use_color:
            sys.stdout.write("\033[2J\033[H")
        else:
            sys.stdout.write("\n" * 50)

    def _render_dashboard(self) -> str:
        """渲染仪表盘内容。"""
        lines = []
        width = 60

        # 标题
        title = "MCPShield Security Dashboard"
        lines.append(self._c("cyan", "=" * width))
        lines.append(self._c("bold", f"  {title}"))
        lines.append(self._c("cyan", "=" * width))
        lines.append("")

        # 安全评分
        score = self._stats.get("security_score", 100.0)
        score_label = self._get_score_label(score)
        score_color = self._get_score_color(score)
        lines.append(f"  Security Score: {self._c(score_color, self._c('bold', f'{score:.0f}/100'))} ({score_label})")
        lines.append(f"  {self._render_progress_bar(score, 50)}")
        lines.append("")

        # 统计面板
        lines.append(self._c("cyan", "-" * width))
        lines.append(self._c("bold", "  STATISTICS"))
        lines.append(self._c("cyan", "-" * width))

        total_requests = self._stats.get("total_requests", 0)
        total_threats = self._stats.get("total_threats", 0)
        total_blocked = self._stats.get("total_blocked", 0)
        total_errors = self._stats.get("total_errors", 0)
        rps = self._stats.get("requests_per_second", 0.0)
        avg_rt = self._stats.get("avg_response_time", 0.0)

        stats_lines = [
            (f"Total Requests:  ", self._c("white", str(total_requests))),
            (f"Requests/sec:    ", self._c("blue", f"{rps:.1f}")),
            (f"Threats:         ", self._c("red" if total_threats > 0 else "green", str(total_threats))),
            (f"Blocked:         ", self._c("yellow" if total_blocked > 0 else "green", str(total_blocked))),
            (f"Errors:          ", self._c("red" if total_errors > 0 else "green", str(total_errors))),
            (f"Avg Response:    ", self._c("white", f"{avg_rt * 1000:.1f}ms")),
        ]

        for label, value in stats_lines:
            lines.append(f"  {label}{value}")

        lines.append("")

        # 威胁分布
        lines.append(self._c("cyan", "-" * width))
        lines.append(self._c("bold", "  THREAT DISTRIBUTION"))
        lines.append(self._c("cyan", "-" * width))

        threat_types = self._stats.get("threat_types", {})
        if threat_types:
            max_count = max(threat_types.values()) if threat_types else 1
            for t_type, count in sorted(threat_types.items(), key=lambda x: -x[1]):
                bar_len = int(30 * count / max_count) if max_count > 0 else 0
                bar = self._c("red", self.BLOCK_FULL * bar_len) + self._c("dim", self.BLOCK_LIGHT * (30 - bar_len))
                lines.append(f"  {t_type[:20]:<20} {bar} {count}")
        else:
            lines.append(self._c("green", "  No threats detected"))

        lines.append("")

        # 方法调用统计
        lines.append(self._c("cyan", "-" * width))
        lines.append(self._c("bold", "  METHOD CALLS"))
        lines.append(self._c("cyan", "-" * width))

        method_counts = self._stats.get("method_counts", {})
        if method_counts:
            max_count = max(method_counts.values()) if method_counts else 1
            for method, count in sorted(method_counts.items(), key=lambda x: -x[1])[:6]:
                bar_len = int(30 * count / max_count) if max_count > 0 else 0
                bar = self._c("blue", self.BLOCK_FULL * bar_len) + self._c("dim", self.BLOCK_LIGHT * (30 - bar_len))
                lines.append(f"  {method[:20]:<20} {bar} {count}")
        else:
            lines.append(self._c("dim", "  No method calls recorded"))

        lines.append("")

        # 最近事件
        lines.append(self._c("cyan", "-" * width))
        lines.append(self._c("bold", "  RECENT EVENTS"))
        lines.append(self._c("cyan", "-" * width))

        if self._events:
            for event in self._events[-6:]:
                event_type = event.get("event_type", "info")
                message = event.get("message", "")
                severity = event.get("severity", "info")

                if severity == "critical":
                    indicator = self._c("red", self._c("bold", "[CRIT]"))
                elif severity == "high":
                    indicator = self._c("red", "[HIGH]")
                elif severity == "medium":
                    indicator = self._c("yellow", "[MED ]")
                elif event_type == "threat":
                    indicator = self._c("yellow", "[!!  ]")
                elif event_type == "block":
                    indicator = self._c("red", "[BLOCK]")
                else:
                    indicator = self._c("green", "[ OK ]")

                lines.append(f"  {indicator} {message[:45]}")
        else:
            lines.append(self._c("dim", "  No recent events"))

        lines.append("")
        lines.append(self._c("cyan", "=" * width))
        lines.append(self._c("dim", f"  Updated: {format_timestamp()} | Press Ctrl+C to exit"))
        lines.append(self._c("cyan", "=" * width))

        return "\n".join(lines) + "\n"

    def _render_progress_bar(self, score: float, width: int = 40) -> str:
        """渲染彩色进度条。"""
        filled = int(width * score / 100)
        empty = width - filled
        color = self._get_score_color(score)
        bar = self._c(color, self.BLOCK_FULL * filled) + self._c("dim", self.BLOCK_LIGHT * empty)
        return f"[{bar}]"

    def _get_score_color(self, score: float) -> str:
        """获取评分颜色名称。"""
        if score >= 90:
            return "green"
        elif score >= 70:
            return "yellow"
        elif score >= 50:
            return "yellow"
        else:
            return "red"

    def _get_score_label(self, score: float) -> str:
        """获取评分标签。"""
        if score >= 90:
            return "Excellent"
        elif score >= 70:
            return "Good"
        elif score >= 50:
            return "Warning"
        elif score >= 30:
            return "Danger"
        else:
            return "Critical"
