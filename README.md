# MCPShield-CLI

> 轻量级终端MCP安全防护引擎

零依赖、跨平台、出站控制、DLP检测、SSRF防护、Prompt注入防御

## 特性

- **零依赖** - 仅使用Python标准库，无需安装任何第三方包
- **跨平台** - 支持Windows、macOS、Linux
- **出站控制** - 域名白名单/黑名单、IP范围限制、端口限制
- **DLP检测** - 敏感数据泄露防护（API Key、密码、Token等）
- **SSRF防护** - 内网IP检测、云元数据端点拦截
- **Prompt注入防御** - 直接注入、间接注入、编码绕过检测
- **实时监控** - TUI仪表盘实时显示安全状态
- **多格式报告** - 支持JSON、HTML、Markdown格式输出

## 安装

```bash
pip install -e .
```

## 使用

```bash
# 扫描MCP服务端点
mcp-shield scan http://localhost:8080

# 实时监控模式
mcp-shield monitor

# 审计策略配置
mcp-shield audit configs/default_policy.json

# 生成报告
mcp-shield report scan_result.json -o html

# 规则管理
mcp-shield rules list
mcp-shield rules add --type dlp --name "custom-rule"

# TUI仪表盘
mcp-shield dashboard

# 版本信息
mcp-shield --version
```

## 许可证

MIT License
