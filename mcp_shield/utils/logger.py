"""
彩色日志工具模块

提供彩色终端日志输出和文件日志记录功能。
支持 DEBUG/INFO/WARNING/ERROR/CRITICAL 五个级别。
"""

import logging
import sys
import os
from typing import Optional


class ColorFormatter(logging.Formatter):
    """ANSI彩色日志格式化器，为不同级别的日志添加颜色。"""

    # ANSI颜色代码
    COLORS = {
        "DEBUG": "\033[36m",       # 青色
        "INFO": "\033[32m",        # 绿色
        "WARNING": "\033[33m",     # 黄色
        "ERROR": "\033[31m",       # 红色
        "CRITICAL": "\033[35m",    # 紫色
    }
    RESET = "\033[0m"
    BOLD = "\033[1m"

    # 级别前缀符号
    SYMBOLS = {
        "DEBUG": "D",
        "INFO": "i",
        "WARNING": "!",
        "ERROR": "X",
        "CRITICAL": "!!",
    }

    def __init__(self, use_color: bool = True, show_time: bool = True) -> None:
        """初始化彩色格式化器。

        Args:
            use_color: 是否启用彩色输出
            show_time: 是否显示时间戳
        """
        super().__init__()
        self.use_color = use_color
        self.show_time = show_time

    def format(self, record: logging.LogRecord) -> str:
        """格式化日志记录。

        Args:
            record: 日志记录对象

        Returns:
            格式化后的日志字符串
        """
        level_name = record.levelname
        symbol = self.SYMBOLS.get(level_name, "?")

        if self.use_color and hasattr(sys.stderr, "isatty") and sys.stderr.isatty():
            color = self.COLORS.get(level_name, self.RESET)
            formatted_level = f"{color}{self.BOLD}[{symbol}]{self.RESET}"
        else:
            formatted_level = f"[{symbol}]"

        message = record.getMessage()

        if self.show_time:
            time_str = self.formatTime(record, "%Y-%m-%d %H:%M:%S")
            return f"{time_str} {formatted_level} {message}"
        else:
            return f"{formatted_level} {message}"


class ColorLogger:
    """彩色日志管理器，提供统一的日志记录接口。"""

    _instances: dict = {}

    def __init__(
        self,
        name: str = "mcp-shield",
        level: int = logging.INFO,
        log_file: Optional[str] = None,
        use_color: bool = True,
    ) -> None:
        """初始化日志管理器。

        Args:
            name: 日志记录器名称
            level: 日志级别
            log_file: 日志文件路径（可选）
            use_color: 是否启用彩色输出
        """
        self.logger = logging.getLogger(name)
        self.logger.setLevel(level)
        self.logger.handlers.clear()

        # 终端处理器
        console_handler = logging.StreamHandler(sys.stderr)
        console_handler.setLevel(level)
        console_formatter = ColorFormatter(use_color=use_color)
        console_handler.setFormatter(console_formatter)
        self.logger.addHandler(console_handler)

        # 文件处理器（可选）
        self.file_handler = None
        if log_file:
            log_dir = os.path.dirname(log_file)
            if log_dir:
                os.makedirs(log_dir, exist_ok=True)
            file_handler = logging.FileHandler(log_file, encoding="utf-8")
            file_handler.setLevel(level)
            file_formatter = ColorFormatter(use_color=False)
            file_handler.setFormatter(file_formatter)
            self.logger.addHandler(file_handler)
            self.file_handler = file_handler

    @classmethod
    def get_logger(
        cls,
        name: str = "mcp-shield",
        level: int = logging.INFO,
        log_file: Optional[str] = None,
        use_color: bool = True,
    ) -> "ColorLogger":
        """获取或创建日志管理器实例（单例模式）。

        Args:
            name: 日志记录器名称
            level: 日志级别
            log_file: 日志文件路径
            use_color: 是否启用彩色输出

        Returns:
            ColorLogger实例
        """
        if name not in cls._instances:
            cls._instances[name] = cls(
                name=name, level=level, log_file=log_file, use_color=use_color
            )
        return cls._instances[name]

    def debug(self, message: str) -> None:
        """记录DEBUG级别日志。"""
        self.logger.debug(message)

    def info(self, message: str) -> None:
        """记录INFO级别日志。"""
        self.logger.info(message)

    def warning(self, message: str) -> None:
        """记录WARNING级别日志。"""
        self.logger.warning(message)

    def error(self, message: str) -> None:
        """记录ERROR级别日志。"""
        self.logger.error(message)

    def critical(self, message: str) -> None:
        """记录CRITICAL级别日志。"""
        self.logger.critical(message)

    def set_level(self, level: int) -> None:
        """动态设置日志级别。

        Args:
            level: 日志级别
        """
        self.logger.setLevel(level)
        for handler in self.logger.handlers:
            handler.setLevel(level)

    def success(self, message: str) -> None:
        """记录成功信息（使用INFO级别，绿色输出）。"""
        if hasattr(sys.stderr, "isatty") and sys.stderr.isatty():
            self.logger.info(f"\033[32m{message}\033[0m")
        else:
            self.logger.info(message)

    def banner(self, text: str) -> None:
        """输出横幅信息。

        Args:
            text: 横幅文本
        """
        line = "=" * 60
        if hasattr(sys.stderr, "isatty") and sys.stderr.isatty():
            self.logger.info(f"\033[36m{line}\033[0m")
            self.logger.info(f"\033[36m  {text}\033[0m")
            self.logger.info(f"\033[36m{line}\033[0m")
        else:
            self.logger.info(line)
            self.logger.info(f"  {text}")
            self.logger.info(line)
