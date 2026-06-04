"""
多格式报告输出器

支持JSON、HTML、Markdown和终端表格格式的安全报告生成。
"""

import json
import time
from typing import Any, Dict, List, Optional

from ..utils.helpers import format_timestamp, format_file_size
from .templates import ReportTemplates


class ReportFormatter:
    """多格式报告输出器。

    将安全扫描和分析结果格式化为不同格式的报告。
    """

    def __init__(self) -> None:
        """初始化报告格式化器。"""
        self._templates = ReportTemplates()

    def format_json(self, data: Dict[str, Any]) -> str:
        """格式化为JSON报告。

        Args:
            data: 报告数据

        Returns:
            JSON格式字符串
        """
        report = self._build_report(data)
        return json.dumps(report, indent=2, ensure_ascii=False)

    def format_html(self, data: Dict[str, Any]) -> str:
        """格式化为HTML报告。

        Args:
            data: 报告数据

        Returns:
            HTML格式字符串
        """
        report = self._build_report(data)
        return self._templates.render_html(report)

    def format_markdown(self, data: Dict[str, Any]) -> str:
        """格式化为Markdown报告。

        Args:
            data: 报告数据

        Returns:
            Markdown格式字符串
        """
        report = self._build_report(data)
        return self._templates.render_markdown(report)

    def format_table(self, data: Dict[str, Any]) -> str:
        """格式化为终端表格报告。

        Args:
            data: 报告数据

        Returns:
            终端表格格式字符串
        """
        report = self._build_report(data)
        return self._templates.render_table(report)

    def format(self, data: Dict[str, Any], fmt: str = "json") -> str:
        """根据格式名称格式化报告。

        Args:
            data: 报告数据
            fmt: 格式名称 (json/html/markdown/table)

        Returns:
            格式化后的报告字符串
        """
        formatters = {
            "json": self.format_json,
            "html": self.format_html,
            "markdown": self.format_markdown,
            "md": self.format_markdown,
            "table": self.format_table,
        }
        formatter = formatters.get(fmt.lower())
        if not formatter:
            raise ValueError(f"不支持的报告格式: {fmt}，支持: {', '.join(formatters.keys())}")
        return formatter(data)

    def _build_report(self, data: Dict[str, Any]) -> Dict[str, Any]:
        """构建标准报告结构。

        Args:
            data: 原始数据

        Returns:
            标准化报告字典
        """
        report = {
            "title": data.get("title", "MCPShield 安全报告"),
            "generated_at": format_timestamp(),
            "version": "1.0.0",
            "summary": self._build_summary(data),
            "security_score": data.get("security_score", 100),
            "threats": data.get("threats", []),
            "rules": data.get("rules", []),
            "recommendations": data.get("recommendations", []),
            "details": data.get("details", {}),
        }

        # 计算安全评分（如果没有提供）
        if "security_score" not in data:
            report["security_score"] = self._calculate_score(data)

        return report

    def _build_summary(self, data: Dict[str, Any]) -> Dict[str, Any]:
        """构建报告摘要。"""
        threats = data.get("threats", [])
        rules = data.get("rules", [])

        threat_count = len(threats)
        critical_count = sum(1 for t in threats if t.get("severity") == "critical")
        high_count = sum(1 for t in threats if t.get("severity") == "high")
        medium_count = sum(1 for t in threats if t.get("severity") == "medium")
        low_count = sum(1 for t in threats if t.get("severity") == "low")

        rule_count = len(rules)
        enabled_rules = sum(1 for r in rules if r.get("enabled", True))

        return {
            "total_threats": threat_count,
            "critical_threats": critical_count,
            "high_threats": high_count,
            "medium_threats": medium_count,
            "low_threats": low_count,
            "total_rules": rule_count,
            "enabled_rules": enabled_rules,
            "target": data.get("target", ""),
            "scan_time": data.get("scan_time", ""),
        }

    def _calculate_score(self, data: Dict[str, Any]) -> float:
        """计算安全评分。"""
        score = 100.0
        threats = data.get("threats", [])

        for threat in threats:
            severity = threat.get("severity", "low")
            if severity == "critical":
                score -= 20
            elif severity == "high":
                score -= 10
            elif severity == "medium":
                score -= 5
            elif severity == "low":
                score -= 2

        return max(0.0, min(100.0, score))
