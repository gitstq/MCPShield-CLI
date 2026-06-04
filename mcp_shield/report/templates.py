"""
报告模板

提供HTML、Markdown和终端表格格式的报告模板。
包含安全评分仪表、威胁分布图（ASCII图表）。
"""

from typing import Any, Dict, List


class ReportTemplates:
    """报告模板类。

    提供HTML、Markdown和终端表格格式的报告渲染模板。
    """

    # ASCII进度条字符
    BAR_FILLED = "#"
    BAR_EMPTY = "-"
    BAR_WIDTH = 40

    def render_html(self, report: Dict[str, Any]) -> str:
        """渲染HTML格式报告。

        Args:
            report: 报告数据字典

        Returns:
            HTML字符串
        """
        summary = report.get("summary", {})
        score = report.get("security_score", 100)
        threats = report.get("threats", [])
        recommendations = report.get("recommendations", [])

        score_color = self._get_score_color(score)
        score_label = self._get_score_label(score)

        # 威胁行
        threat_rows = ""
        for i, threat in enumerate(threats):
            severity = threat.get("severity", "info")
            sev_color = self._get_severity_color_html(severity)
            threat_rows += f"""
            <tr>
                <td>{i + 1}</td>
                <td><span style="color:{sev_color};font-weight:bold;">{severity.upper()}</span></td>
                <td>{threat.get('type', threat.get('rule_name', 'N/A'))}</td>
                <td>{threat.get('message', threat.get('description', 'N/A'))}</td>
            </tr>"""

        # 建议行
        rec_items = ""
        for rec in recommendations:
            rec_items += f"<li>{rec}</li>"

        html = f"""<!DOCTYPE html>
<html lang="zh-CN">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>{report.get('title', 'MCPShield Report')}</title>
    <style>
        * {{ margin: 0; padding: 0; box-sizing: border-box; }}
        body {{ font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, sans-serif;
                background: #0f172a; color: #e2e8f0; line-height: 1.6; padding: 20px; }}
        .container {{ max-width: 900px; margin: 0 auto; }}
        .header {{ text-align: center; padding: 30px 0; border-bottom: 1px solid #1e293b; margin-bottom: 30px; }}
        .header h1 {{ font-size: 28px; color: #38bdf8; margin-bottom: 10px; }}
        .header .subtitle {{ color: #94a3b8; font-size: 14px; }}
        .score-card {{ background: #1e293b; border-radius: 12px; padding: 30px; text-align: center;
                       margin-bottom: 30px; border: 1px solid #334155; }}
        .score-value {{ font-size: 64px; font-weight: bold; color: {score_color}; }}
        .score-label {{ font-size: 18px; color: #94a3b8; margin-top: 10px; }}
        .score-bar {{ width: 100%; height: 8px; background: #334155; border-radius: 4px;
                     margin-top: 20px; overflow: hidden; }}
        .score-bar-fill {{ height: 100%; background: {score_color}; border-radius: 4px;
                          width: {score}%; transition: width 0.3s; }}
        .stats {{ display: grid; grid-template-columns: repeat(auto-fit, minmax(150px, 1fr));
                  gap: 15px; margin-bottom: 30px; }}
        .stat-card {{ background: #1e293b; border-radius: 8px; padding: 20px; text-align: center;
                     border: 1px solid #334155; }}
        .stat-value {{ font-size: 32px; font-weight: bold; color: #38bdf8; }}
        .stat-label {{ font-size: 13px; color: #94a3b8; margin-top: 5px; }}
        .section {{ background: #1e293b; border-radius: 12px; padding: 25px; margin-bottom: 20px;
                   border: 1px solid #334155; }}
        .section h2 {{ font-size: 20px; color: #38bdf8; margin-bottom: 20px;
                       padding-bottom: 10px; border-bottom: 1px solid #334155; }}
        table {{ width: 100%; border-collapse: collapse; }}
        th {{ text-align: left; padding: 12px; background: #0f172a; color: #94a3b8;
             font-size: 13px; text-transform: uppercase; }}
        td {{ padding: 12px; border-bottom: 1px solid #1e293b; font-size: 14px; }}
        tr:hover {{ background: #334155; }}
        .recommendations {{ list-style: none; padding: 0; }}
        .recommendations li {{ padding: 10px 15px; margin-bottom: 8px; background: #0f172a;
                             border-radius: 6px; border-left: 3px solid #38bdf8; font-size: 14px; }}
        .footer {{ text-align: center; padding: 20px 0; color: #64748b; font-size: 12px;
                  border-top: 1px solid #1e293b; margin-top: 30px; }}
        .severity-critical {{ color: #ef4444; }}
        .severity-high {{ color: #f97316; }}
        .severity-medium {{ color: #eab308; }}
        .severity-low {{ color: #22c55e; }}
    </style>
</head>
<body>
    <div class="container">
        <div class="header">
            <h1>{report.get('title', 'MCPShield Security Report')}</h1>
            <div class="subtitle">Generated: {report.get('generated_at', '')} | MCPShield v{report.get('version', '1.0.0')}</div>
        </div>

        <div class="score-card">
            <div class="score-value">{score}</div>
            <div class="score-label">Security Score - {score_label}</div>
            <div class="score-bar"><div class="score-bar-fill"></div></div>
        </div>

        <div class="stats">
            <div class="stat-card">
                <div class="stat-value">{summary.get('total_threats', 0)}</div>
                <div class="stat-label">Total Threats</div>
            </div>
            <div class="stat-card">
                <div class="stat-value" style="color:#ef4444;">{summary.get('critical_threats', 0)}</div>
                <div class="stat-label">Critical</div>
            </div>
            <div class="stat-card">
                <div class="stat-value" style="color:#f97316;">{summary.get('high_threats', 0)}</div>
                <div class="stat-label">High</div>
            </div>
            <div class="stat-card">
                <div class="stat-value" style="color:#eab308;">{summary.get('medium_threats', 0)}</div>
                <div class="stat-label">Medium</div>
            </div>
            <div class="stat-card">
                <div class="stat-value" style="color:#22c55e;">{summary.get('low_threats', 0)}</div>
                <div class="stat-label">Low</div>
            </div>
            <div class="stat-card">
                <div class="stat-value">{summary.get('enabled_rules', 0)}</div>
                <div class="stat-label">Active Rules</div>
            </div>
        </div>

        {"<div class='section'><h2>Threats Detected</h2><table><tr><th>#</th><th>Severity</th><th>Type</th><th>Details</th></tr>" + threat_rows + "</table></div>" if threats else "<div class='section'><h2>Threats Detected</h2><p style='color:#22c55e;'>No threats detected. System appears secure.</p></div>"}

        {"<div class='section'><h2>Recommendations</h2><ul class='recommendations'>" + rec_items + "</ul></div>" if recommendations else ""}

        <div class="footer">
            <p>MCPShield-CLI v{report.get('version', '1.0.0')} | Generated at {report.get('generated_at', '')}</p>
        </div>
    </div>
</body>
</html>"""
        return html

    def render_markdown(self, report: Dict[str, Any]) -> str:
        """渲染Markdown格式报告。

        Args:
            report: 报告数据字典

        Returns:
            Markdown字符串
        """
        summary = report.get("summary", {})
        score = report.get("security_score", 100)
        threats = report.get("threats", [])
        recommendations = report.get("recommendations", [])

        score_label = self._get_score_label(score)
        score_bar = self._render_ascii_bar(score)

        lines = [
            f"# {report.get('title', 'MCPShield Security Report')}",
            "",
            f"> Generated: {report.get('generated_at', '')} | MCPShield v{report.get('version', '1.0.0')}",
            "",
            "## Security Score",
            "",
            f"**{score}/100** - {score_label}",
            "",
            score_bar,
            "",
            "## Summary",
            "",
            f"| Metric | Value |",
            f"|--------|-------|",
            f"| Total Threats | {summary.get('total_threats', 0)} |",
            f"| Critical | {summary.get('critical_threats', 0)} |",
            f"| High | {summary.get('high_threats', 0)} |",
            f"| Medium | {summary.get('medium_threats', 0)} |",
            f"| Low | {summary.get('low_threats', 0)} |",
            f"| Active Rules | {summary.get('enabled_rules', 0)} |",
            "",
        ]

        # 威胁分布图
        if threats:
            lines.append("## Threat Distribution")
            lines.append("")
            lines.append(self._render_ascii_chart(summary))
            lines.append("")

        # 威胁详情
        lines.append("## Threats Detected")
        lines.append("")
        if threats:
            lines.append("| # | Severity | Type | Details |")
            lines.append("|---|----------|------|---------|")
            for i, threat in enumerate(threats):
                severity = threat.get("severity", "info")
                t_type = threat.get("type", threat.get("rule_name", "N/A"))
                message = threat.get("message", threat.get("description", "N/A"))
                lines.append(f"| {i + 1} | {severity.upper()} | {t_type} | {message} |")
        else:
            lines.append("No threats detected. System appears secure.")
        lines.append("")

        # 建议
        if recommendations:
            lines.append("## Recommendations")
            lines.append("")
            for rec in recommendations:
                lines.append(f"- {rec}")
            lines.append("")

        lines.append("---")
        lines.append(f"*MCPShield-CLI v{report.get('version', '1.0.0')}*")

        return "\n".join(lines)

    def render_table(self, report: Dict[str, Any]) -> str:
        """渲染终端表格格式报告。

        Args:
            report: 报告数据字典

        Returns:
            终端表格字符串
        """
        summary = report.get("summary", {})
        score = report.get("security_score", 100)
        threats = report.get("threats", [])
        recommendations = report.get("recommendations", [])

        score_label = self._get_score_label(score)
        score_bar = self._render_ascii_bar(score)

        lines = []
        lines.append("=" * 60)
        lines.append(f"  {report.get('title', 'MCPShield Security Report')}")
        lines.append("=" * 60)
        lines.append(f"  Generated: {report.get('generated_at', '')}")
        lines.append(f"  Version:   {report.get('version', '1.0.0')}")
        lines.append("")

        # 安全评分
        lines.append(f"  Security Score: {score}/100 ({score_label})")
        lines.append(f"  {score_bar}")
        lines.append("")

        # 摘要
        lines.append("-" * 60)
        lines.append("  SUMMARY")
        lines.append("-" * 60)
        lines.append(f"  Total Threats:  {summary.get('total_threats', 0)}")
        lines.append(f"  Critical:       {summary.get('critical_threats', 0)}")
        lines.append(f"  High:           {summary.get('high_threats', 0)}")
        lines.append(f"  Medium:         {summary.get('medium_threats', 0)}")
        lines.append(f"  Low:            {summary.get('low_threats', 0)}")
        lines.append(f"  Active Rules:   {summary.get('enabled_rules', 0)}")
        lines.append("")

        # 威胁分布
        if threats:
            lines.append("-" * 60)
            lines.append("  THREAT DISTRIBUTION")
            lines.append("-" * 60)
            lines.append(self._render_ascii_chart(summary))
            lines.append("")

        # 威胁列表
        lines.append("-" * 60)
        lines.append("  THREATS DETECTED")
        lines.append("-" * 60)
        if threats:
            for i, threat in enumerate(threats):
                severity = threat.get("severity", "info").upper()
                t_type = threat.get("type", threat.get("rule_name", "N/A"))
                message = threat.get("message", threat.get("description", "N/A"))
                lines.append(f"  [{i + 1}] [{severity:8s}] {t_type}: {message}")
        else:
            lines.append("  No threats detected. System appears secure.")
        lines.append("")

        # 建议
        if recommendations:
            lines.append("-" * 60)
            lines.append("  RECOMMENDATIONS")
            lines.append("-" * 60)
            for i, rec in enumerate(recommendations):
                lines.append(f"  {i + 1}. {rec}")
            lines.append("")

        lines.append("=" * 60)

        return "\n".join(lines)

    def _render_ascii_bar(self, score: float, width: int = 40) -> str:
        """渲染ASCII进度条。

        Args:
            score: 分数值 (0-100)
            width: 进度条宽度

        Returns:
            ASCII进度条字符串
        """
        filled = int(width * score / 100)
        empty = width - filled
        return f"[{self.BAR_FILLED * filled}{self.BAR_EMPTY * empty}] {score:.0f}%"

    def _render_ascii_chart(self, summary: Dict[str, Any]) -> str:
        """渲染ASCII威胁分布图。

        Args:
            summary: 摘要数据

        Returns:
            ASCII图表字符串
        """
        categories = [
            ("Critical", summary.get("critical_threats", 0)),
            ("High", summary.get("high_threats", 0)),
            ("Medium", summary.get("medium_threats", 0)),
            ("Low", summary.get("low_threats", 0)),
        ]

        max_count = max((c[1] for c in categories), default=1) or 1
        max_label_len = max(len(c[0]) for c in categories)
        bar_width = 30

        lines = []
        for label, count in categories:
            bar_len = int(bar_width * count / max_count) if max_count > 0 else 0
            bar = self.BAR_FILLED * bar_len + self.BAR_EMPTY * (bar_width - bar_len)
            padded_label = label.ljust(max_label_len)
            lines.append(f"  {padded_label} | {bar} | {count}")

        return "\n".join(lines)

    def _get_score_color(self, score: float) -> str:
        """获取评分对应的颜色（HTML用）。"""
        if score >= 90:
            return "#22c55e"
        elif score >= 70:
            return "#eab308"
        elif score >= 50:
            return "#f97316"
        else:
            return "#ef4444"

    def _get_score_label(self, score: float) -> str:
        """获取评分对应的标签。"""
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

    def _get_severity_color_html(self, severity: str) -> str:
        """获取严重程度对应的HTML颜色。"""
        colors = {
            "critical": "#ef4444",
            "high": "#f97316",
            "medium": "#eab308",
            "low": "#22c55e",
            "info": "#38bdf8",
        }
        return colors.get(severity.lower(), "#94a3b8")
