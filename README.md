<p align="center">
  <img src="https://img.shields.io/badge/version-v1.0.0-blue?style=for-the-badge" alt="Version" />
  <img src="https://img.shields.io/badge/python-3.8%2B-green?style=for-the-badge" alt="Python" />
  <img src="https://img.shields.io/badge/license-MIT-orange?style=for-the-badge" alt="License" />
  <img src="https://img.shields.io/badge/dependencies-zero-red?style=for-the-badge" alt="Zero Dependencies" />
  <img src="https://img.shields.io/badge/tests-103%20passed-success?style=for-the-badge" alt="Tests" />
</p>

<h1 align="center">🛡️ MCPShield-CLI</h1>

<p align="center">
  <strong>轻量级终端MCP安全防护引擎</strong><br/>
  <em>Lightweight Terminal MCP Security Protection Engine</em><br/>
  <em>輕量級終端MCP安全防護引擎</em>
</p>

<p align="center">
  <a href="#简体中文">简体中文</a> ·
  <a href="#繁體中文">繁體中文</a> ·
  <a href="#english">English</a>
</p>

---

## 📑 目录

- [简体中文](#简体中文)
  - [🎉 项目介绍](#-项目介绍)
  - [✨ 核心特性](#-核心特性)
  - [🚀 快速开始](#-快速开始)
  - [📖 详细使用指南](#-详细使用指南)
  - [💡 设计思路与迭代规划](#-设计思路与迭代规划)
  - [📦 安装与部署](#-安装与部署)
  - [🤝 贡献指南](#-贡献指南)
  - [📄 开源协议](#-开源协议)
- [繁體中文](#繁體中文)
- [English](#english)

---

# 简体中文

## 🎉 项目介绍

**MCPShield-CLI** 是一款专为 AI Agent 生态设计的轻量级终端 MCP（Model Context Protocol）安全防护引擎。随着 MCP 协议的快速普及，AI Agent 通过 MCP 工具调用访问外部资源时面临全新的安全威胁——包括数据泄露（DLP）、服务端请求伪造（SSRF）、Prompt 注入攻击以及不受控的出站网络访问。

**解决的核心痛点：**
- 🔒 AI Agent 通过 MCP 调用外部工具时，缺乏统一的安全防护层
- 🚨 敏感数据（API Key、密码、Token）可能通过 Agent 响应被泄露
- 🌐 Agent 可能被诱导访问内网资源或云元数据端点（SSRF 攻击）
- 💉 恶意 Prompt 注入可能劫持 Agent 行为
- 📊 缺乏对 MCP 流量的可视化监控和审计能力

**自研差异化亮点：**
- ✅ **零外部依赖** — 纯 Python 标准库实现，无需安装任何第三方包
- ✅ **四大安全引擎** — 出站控制 + DLP 防泄漏 + SSRF 防护 + Prompt 注入检测
- ✅ **声明式策略配置** — JSON 格式策略文件，支持继承和覆盖
- ✅ **实时 TUI 仪表盘** — 终端内实时监控安全状态
- ✅ **多格式报告输出** — JSON / HTML / Markdown / 终端表格
- ✅ **跨平台兼容** — Windows / macOS / Linux 全平台支持

**灵感来源：** 随着 MCP 协议成为 AI Agent 生态的核心通信标准，安全防护成为亟待解决的基础设施问题。MCPShield-CLI 借鉴了网络安全领域防火墙的设计理念，将其适配到 MCP 协议场景，为 AI Agent 提供全方位的安全防护。

## ✨ 核心特性

### 🌐 出站控制引擎
- **域名黑白名单** — 支持通配符匹配，精确控制 Agent 可访问的域名
- **IP 范围限制** — 支持 CIDR 格式的 IP 段控制
- **端口限制** — 阻断危险端口（SSH、数据库等），仅开放安全端口
- **协议限制** — 阻断 ftp、gopher、file 等不安全协议

### 🔐 数据防泄漏引擎（DLP）
- **API Key 检测** — 识别 GitHub/GCP/AWS 等平台的 API 密钥
- **密码检测** — 捕获响应中的明文密码
- **Token 检测** — 检测 Bearer Token、JWT 等认证凭证
- **私钥检测** — 识别 RSA/ECDSA 等私钥泄露
- **个人信息检测** — 邮箱、手机号、身份证号等敏感信息
- **自定义敏感词** — 支持用户自定义敏感词列表

### 🛡️ SSRF 防护引擎
- **内网 IP 检测** — 阻断 10.0.0.0/8、172.16.0.0/12、192.168.0.0/16 等私有网段
- **云元数据拦截** — 阻断 169.254.169.254（AWS/GCP/Azure 元数据端点）
- **回环地址阻断** — 阻断 127.0.0.0/8 和 ::1
- **DNS 重绑定检测** — 防御 DNS 重绑定攻击
- **编码绕过防护** — 检测 IP 十进制、八进制、十六进制编码绕过

### 💉 Prompt 注入检测引擎
- **直接注入检测** — 识别 "ignore previous instructions" 等经典注入模式
- **间接注入检测** — 识别通过数据载荷隐藏的注入指令
- **越狱模式检测** — 识别 "DAN"、"Developer Mode" 等越狱尝试
- **系统提示词泄露** — 检测 Agent 响应中泄露的系统提示词
- **中文注入检测** — 支持中文 Prompt 注入模式识别
- **多层编码检测** — 识别 Base64、Unicode、HTML 实体编码的注入

### 📊 实时监控与报告
- **TUI 仪表盘** — 终端内实时显示请求数、威胁数、阻断数、安全评分
- **多格式报告** — JSON / HTML（暗色主题）/ Markdown / 终端表格
- **安全评分** — 综合评估安全态势，0-100 分量化展示

## 🚀 快速开始

### 环境要求

- **Python** 3.8 或更高版本
- **操作系统**：Windows / macOS / Linux
- **零外部依赖** — 无需安装任何第三方包

### 安装

```bash
# 克隆仓库
git clone https://github.com/gitstq/MCPShield-CLI.git
cd MCPShield-CLI

# 安装（开发模式）
pip install -e .

# 或直接使用（无需安装）
python -m mcp_shield.cli --version
```

### 快速验证

```bash
# 查看版本信息
mcp-shield --version

# 查看帮助信息
mcp-shield --help

# 查看内置安全规则
mcp-shield rules list

# 审计默认策略配置
mcp-shield audit configs/default_policy.json
```

## 📖 详细使用指南

### 1. 扫描 MCP 服务端点

```bash
# 扫描指定 MCP 端点
mcp-shield scan http://localhost:8080

# 扫描并输出详细结果
mcp-shield scan http://localhost:8080 --verbose

# 扫描并保存结果
mcp-shield scan http://localhost:8080 --output scan_result.json
```

### 2. 实时监控模式

```bash
# 启动实时监控（使用默认策略）
mcp-shield monitor

# 使用自定义策略启动监控
mcp-shield monitor --policy my_policy.json

# 设置监控采样间隔（秒）
mcp-shield monitor --interval 5
```

### 3. 策略审计

```bash
# 审计策略配置文件
mcp-shield audit configs/default_policy.json

# 审计并输出详细信息
mcp-shield audit configs/default_policy.json --verbose
```

### 4. 报告生成

```bash
# 生成 JSON 格式报告
mcp-shield report scan_result.json -o json

# 生成 HTML 格式报告（暗色主题）
mcp-shield report scan_result.json -o html

# 生成 Markdown 格式报告
mcp-shield report scan_result.json -o markdown

# 生成终端表格报告
mcp-shield report scan_result.json -o table
```

### 5. 规则管理

```bash
# 列出所有规则
mcp-shield rules list

# 添加自定义 DLP 规则
mcp-shield rules add --type dlp --name "custom-dlp" --pattern "SECRET_KEY"

# 移除指定规则
mcp-shield rules remove --id custom-dlp

# 测试规则
mcp-shield rules test --type ssrf --url "http://169.254.169.254/latest/meta-data/"
```

### 6. TUI 仪表盘

```bash
# 启动 TUI 仪表盘
mcp-shield dashboard

# 使用自定义策略
mcp-shield dashboard --policy my_policy.json
```

### 策略配置示例

默认策略配置文件 `configs/default_policy.json`：

```json
{
  "version": "1.0",
  "name": "default",
  "description": "MCPShield默认安全策略配置",
  "outbound": {
    "enabled": true,
    "blocked_ports": [22, 23, 25, 445, 3306, 5432, 6379, 27017],
    "allowed_ports": [80, 443, 8080, 8443],
    "blocked_schemes": ["ftp", "sftp", "telnet", "gopher", "file", "data"],
    "blocked_hosts": [],
    "allowed_hosts": [],
    "allow_private": false
  },
  "dlp": {
    "enabled": true,
    "detect_api_keys": true,
    "detect_passwords": true,
    "detect_tokens": true,
    "detect_private_keys": true,
    "detect_emails": true,
    "detect_phones": true,
    "detect_id_cards": true,
    "custom_sensitive_words": []
  },
  "ssrf": {
    "enabled": true,
    "allow_private": false,
    "allow_metadata": false,
    "allow_loopback": false,
    "blocked_hosts": [],
    "blocked_ranges": []
  },
  "prompt_injection": {
    "enabled": true,
    "detect_direct": true,
    "detect_indirect": true,
    "detect_jailbreak": true,
    "detect_system_leak": true,
    "detect_encoding_bypass": true
  }
}
```

## 💡 设计思路与迭代规划

### 设计理念

MCPShield-CLI 的设计遵循以下核心理念：

1. **零依赖原则** — 仅使用 Python 标准库，确保在任何 Python 环境下都能直接运行，无版本冲突风险
2. **纵深防御** — 四层安全引擎相互配合，从网络层到应用层提供全方位防护
3. **声明式配置** — 安全策略通过 JSON 文件声明，支持继承和覆盖，便于团队协作和版本管理
4. **可观测性** — 实时监控和多格式报告，让安全态势一目了然

### 技术选型原因

| 技术 | 选择原因 |
|------|----------|
| Python | 生态最成熟、AI/安全领域主流语言、标准库丰富 |
| JSON 配置 | 零依赖解析、可读性好、与 MCP 协议（JSON-RPC 2.0）天然兼容 |
| argparse | 标准库 CLI 框架、无额外依赖 |
| unittest | 标准库测试框架、CI/CD 友好 |

### 后续迭代计划

- [ ] 🔌 **MCP 代理模式** — 作为 MCP 代理中间件，透明拦截和分析流量
- [ ] 📡 **WebSocket 支持** — 实时推送安全告警到 Webhook/Slack/飞书
- [ ] 🧠 **AI 增强检测** — 集成 LLM 进行智能威胁分析
- [ ] 📦 **PyPI 发布** — 支持 `pip install mcp-shield` 一键安装
- [ ] 🔄 **规则热更新** — 运行时动态加载/卸载规则，无需重启
- [ ] 🌐 **Web 管理界面** — 提供浏览器端的安全管理面板

## 📦 安装与部署

### 方式一：Git 克隆（推荐）

```bash
git clone https://github.com/gitstq/MCPShield-CLI.git
cd MCPShield-CLI
pip install -e .
```

### 方式二：直接运行

```bash
git clone https://github.com/gitstq/MCPShield-CLI.git
cd MCPShield-CLI
python -m mcp_shield.cli <command>
```

### 方式三：作为库引入

```python
from mcp_shield.engine.analyzer import MCPAnalyzer
from mcp_shield.rules.engine import RuleEngine

# 创建分析器
analyzer = MCPAnalyzer()

# 创建规则引擎
engine = RuleEngine()
engine.load_default_rules()

# 分析 MCP 请求
result = analyzer.analyze_request(request_data)

# 评估安全规则
violations = engine.evaluate(result)
```

### 运行测试

```bash
cd MCPShield-CLI
python -m unittest discover tests/ -v
```

## 🤝 贡献指南

我们欢迎所有形式的贡献！请遵循以下流程：

1. **Fork** 本仓库
2. 创建特性分支：`git checkout -b feat/your-feature`
3. 提交更改：`git commit -m "feat: 添加新特性"`
4. 推送分支：`git push origin feat/your-feature`
5. 提交 **Pull Request**

**提交规范：**
- `feat:` 新增功能
- `fix:` 修复问题
- `docs:` 文档更新
- `refactor:` 代码重构
- `test:` 测试相关
- `chore:` 构建/工具链相关

**Issue 反馈：**
- 提交 Issue 时请附上复现步骤、期望行为和实际行为
- 标注优先级标签（P0/P1/P2）

## 📄 开源协议

本项目基于 [MIT License](LICENSE) 开源。

---

# 繁體中文

## 🎉 專案介紹

**MCPShield-CLI** 是一款專為 AI Agent 生態設計的輕量級終端 MCP（Model Context Protocol）安全防護引擎。隨著 MCP 協議的快速普及，AI Agent 透過 MCP 工具呼叫存取外部資源時面臨全新的安全威脅——包括資料外洩（DLP）、伺服器端請求偽造（SSRF）、Prompt 注入攻擊以及不受控的出站網路存取。

**解決的核心痛點：**
- 🔒 AI Agent 透過 MCP 呼叫外部工具時，缺乏統一的安全防護層
- 🚨 敏感資料（API Key、密碼、Token）可能透過 Agent 回應被外洩
- 🌐 Agent 可能被誘導存取內網資源或雲端元資料端點（SSRF 攻擊）
- 💉 惡意 Prompt 注入可能劫持 Agent 行為
- 📊 缺乏對 MCP 流量的視覺化監控和稽核能力

**自研差異化亮點：**
- ✅ **零外部依賴** — 純 Python 標準庫實現，無需安裝任何第三方套件
- ✅ **四大安全引擎** — 出站控制 + DLP 防外洩 + SSRF 防護 + Prompt 注入偵測
- ✅ **宣告式策略配置** — JSON 格式策略檔案，支援繼承和覆蓋
- ✅ **即時 TUI 儀表板** — 終端內即時監控安全狀態
- ✅ **多格式報告輸出** — JSON / HTML / Markdown / 終端表格
- ✅ **跨平台相容** — Windows / macOS / Linux 全平台支援

**靈感來源：** 隨著 MCP 協議成為 AI Agent 生態的核心通訊標準，安全防護成為亟待解決的基礎設施問題。MCPShield-CLI 借鑒了網路安全領域防火牆的設計理念，將其適配到 MCP 協議場景，為 AI Agent 提供全方位的安全防護。

## ✨ 核心特性

### 🌐 出站控制引擎
- **網域黑白名單** — 支援萬用字元匹配，精確控制 Agent 可存取的網域
- **IP 範圍限制** — 支援 CIDR 格式的 IP 區段控制
- **連接埠限制** — 阻斷危險連接埠（SSH、資料庫等），僅開放安全連接埠
- **協議限制** — 阻斷 ftp、gopher、file 等不安全協議

### 🔐 資料防外洩引擎（DLP）
- **API Key 偵測** — 識別 GitHub/GCP/AWS 等平台的 API 金鑰
- **密碼偵測** — 捕獲回應中的明文密碼
- **Token 偵測** — 偵測 Bearer Token、JWT 等認證憑證
- **私鑰偵測** — 識別 RSA/ECDSA 等私鑰外洩
- **個人資訊偵測** — 郵箱、手機號、身份證號等敏感資訊
- **自訂敏感詞** — 支援使用者自訂敏感詞列表

### 🛡️ SSRF 防護引擎
- **內網 IP 偵測** — 阻斷 10.0.0.0/8、172.16.0.0/12、192.168.0.0/16 等私有網段
- **雲端元資料攔截** — 阻斷 169.254.169.254（AWS/GCP/Azure 元資料端點）
- **迴環位址阻斷** — 阻斷 127.0.0.0/8 和 ::1
- **DNS 重綁定偵測** — 防禦 DNS 重綁定攻擊
- **編碼繞過防護** — 偵測 IP 十進制、八進制、十六進制編碼繞過

### 💉 Prompt 注入偵測引擎
- **直接注入偵測** — 識別 "ignore previous instructions" 等經典注入模式
- **間接注入偵測** — 識別透過資料載荷隱藏的注入指令
- **越獄模式偵測** — 識別 "DAN"、"Developer Mode" 等越獄嘗試
- **系統提示詞洩露** — 偵測 Agent 回應中洩露的系統提示詞
- **中文注入偵測** — 支援中文 Prompt 注入模式識別
- **多層編碼偵測** — 識別 Base64、Unicode、HTML 實體編碼的注入

### 📊 即時監控與報告
- **TUI 儀表板** — 終端內即時顯示請求數、威脅數、阻斷數、安全評分
- **多格式報告** — JSON / HTML（暗色主題）/ Markdown / 終端表格
- **安全評分** — 綜合評估安全態勢，0-100 分量化展示

## 🚀 快速開始

### 環境要求

- **Python** 3.8 或更高版本
- **作業系統**：Windows / macOS / Linux
- **零外部依賴** — 無需安裝任何第三方套件

### 安裝

```bash
# 克隆倉庫
git clone https://github.com/gitstq/MCPShield-CLI.git
cd MCPShield-CLI

# 安裝（開發模式）
pip install -e .

# 或直接使用（無需安裝）
python -m mcp_shield.cli --version
```

### 快速驗證

```bash
# 查看版本資訊
mcp-shield --version

# 查看說明資訊
mcp-shield --help

# 查看內建安全規則
mcp-shield rules list

# 稽核預設策略配置
mcp-shield audit configs/default_policy.json
```

## 📖 詳細使用指南

### 1. 掃描 MCP 服務端點

```bash
# 掃描指定 MCP 端點
mcp-shield scan http://localhost:8080

# 掃描並輸出詳細結果
mcp-shield scan http://localhost:8080 --verbose

# 掃描並儲存結果
mcp-shield scan http://localhost:8080 --output scan_result.json
```

### 2. 即時監控模式

```bash
# 啟動即時監控（使用預設策略）
mcp-shield monitor

# 使用自訂策略啟動監控
mcp-shield monitor --policy my_policy.json

# 設定監控取樣間隔（秒）
mcp-shield monitor --interval 5
```

### 3. 策略稽核

```bash
# 稽核策略配置檔案
mcp-shield audit configs/default_policy.json

# 稽核並輸出詳細資訊
mcp-shield audit configs/default_policy.json --verbose
```

### 4. 報告生成

```bash
# 生成 JSON 格式報告
mcp-shield report scan_result.json -o json

# 生成 HTML 格式報告（暗色主題）
mcp-shield report scan_result.json -o html

# 生成 Markdown 格式報告
mcp-shield report scan_result.json -o markdown

# 生成終端表格報告
mcp-shield report scan_result.json -o table
```

### 5. 規則管理

```bash
# 列出所有規則
mcp-shield rules list

# 新增自訂 DLP 規則
mcp-shield rules add --type dlp --name "custom-dlp" --pattern "SECRET_KEY"

# 移除指定規則
mcp-shield rules remove --id custom-dlp

# 測試規則
mcp-shield rules test --type ssrf --url "http://169.254.169.254/latest/meta-data/"
```

### 6. TUI 儀表板

```bash
# 啟動 TUI 儀表板
mcp-shield dashboard

# 使用自訂策略
mcp-shield dashboard --policy my_policy.json
```

## 💡 設計思路與迭代規劃

### 設計理念

1. **零依賴原則** — 僅使用 Python 標準庫，確保在任何 Python 環境下都能直接執行
2. **縱深防禦** — 四層安全引擎相互配合，從網路層到應用層提供全方位防護
3. **宣告式配置** — 安全策略透過 JSON 檔案宣告，支援繼承和覆蓋
4. **可觀測性** — 即時監控和多格式報告，讓安全態勢一目了然

### 後續迭代計畫

- [ ] 🔌 **MCP 代理模式** — 作為 MCP 代理中介軟體，透明攔截和分析流量
- [ ] 📡 **WebSocket 支援** — 即時推送安全警報到 Webhook/Slack/飛書
- [ ] 🧠 **AI 增強偵測** — 整合 LLM 進行智慧威脅分析
- [ ] 📦 **PyPI 發布** — 支援 `pip install mcp-shield` 一鍵安裝
- [ ] 🔄 **規則熱更新** — 執行時動態載入/卸載規則，無需重啟
- [ ] 🌐 **Web 管理介面** — 提供瀏覽器端的安全管理面板

## 📦 安裝與部署

```bash
# 方式一：Git 克隆（推薦）
git clone https://github.com/gitstq/MCPShield-CLI.git
cd MCPShield-CLI
pip install -e .

# 方式二：直接執行
git clone https://github.com/gitstq/MCPShield-CLI.git
cd MCPShield-CLI
python -m mcp_shield.cli <command>

# 方式三：作為庫引入
from mcp_shield.engine.analyzer import MCPAnalyzer
from mcp_shield.rules.engine import RuleEngine
```

### 執行測試

```bash
cd MCPShield-CLI
python -m unittest discover tests/ -v
```

## 🤝 貢獻指南

1. **Fork** 本倉庫
2. 建立特性分支：`git checkout -b feat/your-feature`
3. 提交變更：`git commit -m "feat: 新增新特性"`
4. 推送分支：`git push origin feat/your-feature`
5. 提交 **Pull Request**

## 📄 開源協議

本專案基於 [MIT License](LICENSE) 開源。

---

# English

## 🎉 Project Introduction

**MCPShield-CLI** is a lightweight terminal MCP (Model Context Protocol) security protection engine designed specifically for the AI Agent ecosystem. As the MCP protocol rapidly gains adoption, AI Agents accessing external resources through MCP tool calls face emerging security threats — including Data Loss Prevention (DLP), Server-Side Request Forgery (SSRF), Prompt Injection attacks, and uncontrolled outbound network access.

**Core Pain Points Solved:**
- 🔒 AI Agents lack a unified security protection layer when calling external tools via MCP
- 🚨 Sensitive data (API Keys, passwords, tokens) may be leaked through Agent responses
- 🌐 Agents may be tricked into accessing internal network resources or cloud metadata endpoints (SSRF attacks)
- 💉 Malicious Prompt injection may hijack Agent behavior
- 📊 Lack of visual monitoring and audit capabilities for MCP traffic

**Differentiated Highlights:**
- ✅ **Zero External Dependencies** — Pure Python standard library implementation, no third-party packages required
- ✅ **Four Security Engines** — Outbound Control + DLP + SSRF Protection + Prompt Injection Detection
- ✅ **Declarative Policy Configuration** — JSON format policy files with inheritance and override support
- ✅ **Real-time TUI Dashboard** — Live security status monitoring within the terminal
- ✅ **Multi-format Reports** — JSON / HTML / Markdown / Terminal Table
- ✅ **Cross-platform Compatible** — Full support for Windows / macOS / Linux

**Inspiration:** As MCP becomes the core communication standard for the AI Agent ecosystem, security protection has become an urgent infrastructure challenge. MCPShield-CLI adapts the design philosophy of network security firewalls to the MCP protocol scenario, providing comprehensive security protection for AI Agents.

## ✨ Core Features

### 🌐 Outbound Control Engine
- **Domain Whitelist/Blacklist** — Wildcard matching support for precise domain access control
- **IP Range Restrictions** — CIDR format IP segment control
- **Port Restrictions** — Block dangerous ports (SSH, databases, etc.), only allow safe ports
- **Protocol Restrictions** — Block insecure protocols (ftp, gopher, file, etc.)

### 🔐 Data Loss Prevention Engine (DLP)
- **API Key Detection** — Identify API keys from GitHub/GCP/AWS and other platforms
- **Password Detection** — Capture plaintext passwords in responses
- **Token Detection** — Detect Bearer Tokens, JWTs, and other authentication credentials
- **Private Key Detection** — Identify RSA/ECDSA private key leaks
- **Personal Information Detection** — Emails, phone numbers, ID numbers, and other sensitive data
- **Custom Sensitive Words** — Support user-defined sensitive word lists

### 🛡️ SSRF Protection Engine
- **Private IP Detection** — Block 10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16 and other private ranges
- **Cloud Metadata Interception** — Block 169.254.169.254 (AWS/GCP/Azure metadata endpoints)
- **Loopback Address Blocking** — Block 127.0.0.0/8 and ::1
- **DNS Rebinding Detection** — Defense against DNS rebinding attacks
- **Encoding Bypass Protection** — Detect IP decimal, octal, hexadecimal encoding bypasses

### 💉 Prompt Injection Detection Engine
- **Direct Injection Detection** — Identify classic injection patterns like "ignore previous instructions"
- **Indirect Injection Detection** — Identify injection commands hidden in data payloads
- **Jailbreak Mode Detection** — Identify "DAN", "Developer Mode" and other jailbreak attempts
- **System Prompt Leak Detection** — Detect system prompts leaked in Agent responses
- **Chinese Injection Detection** — Support for Chinese Prompt injection pattern recognition
- **Multi-layer Encoding Detection** — Identify Base64, Unicode, HTML entity encoded injections

### 📊 Real-time Monitoring & Reporting
- **TUI Dashboard** — Live display of request count, threat count, block count, and security score
- **Multi-format Reports** — JSON / HTML (dark theme) / Markdown / Terminal Table
- **Security Scoring** — Comprehensive security posture assessment, 0-100 quantitative score

## 🚀 Quick Start

### Requirements

- **Python** 3.8 or higher
- **OS**: Windows / macOS / Linux
- **Zero External Dependencies** — No third-party packages needed

### Installation

```bash
# Clone the repository
git clone https://github.com/gitstq/MCPShield-CLI.git
cd MCPShield-CLI

# Install (development mode)
pip install -e .

# Or run directly (no installation needed)
python -m mcp_shield.cli --version
```

### Quick Verification

```bash
# Check version
mcp-shield --version

# View help
mcp-shield --help

# List built-in security rules
mcp-shield rules list

# Audit default policy configuration
mcp-shield audit configs/default_policy.json
```

## 📖 Detailed Usage Guide

### 1. Scan MCP Service Endpoints

```bash
# Scan a specific MCP endpoint
mcp-shield scan http://localhost:8080

# Scan with verbose output
mcp-shield scan http://localhost:8080 --verbose

# Scan and save results
mcp-shield scan http://localhost:8080 --output scan_result.json
```

### 2. Real-time Monitoring Mode

```bash
# Start monitoring (default policy)
mcp-shield monitor

# Start with custom policy
mcp-shield monitor --policy my_policy.json

# Set monitoring interval (seconds)
mcp-shield monitor --interval 5
```

### 3. Policy Audit

```bash
# Audit policy configuration
mcp-shield audit configs/default_policy.json

# Audit with verbose output
mcp-shield audit configs/default_policy.json --verbose
```

### 4. Report Generation

```bash
# Generate JSON report
mcp-shield report scan_result.json -o json

# Generate HTML report (dark theme)
mcp-shield report scan_result.json -o html

# Generate Markdown report
mcp-shield report scan_result.json -o markdown

# Generate terminal table report
mcp-shield report scan_result.json -o table
```

### 5. Rule Management

```bash
# List all rules
mcp-shield rules list

# Add custom DLP rule
mcp-shield rules add --type dlp --name "custom-dlp" --pattern "SECRET_KEY"

# Remove a rule
mcp-shield rules remove --id custom-dlp

# Test a rule
mcp-shield rules test --type ssrf --url "http://169.254.169.254/latest/meta-data/"
```

### 6. TUI Dashboard

```bash
# Launch TUI dashboard
mcp-shield dashboard

# With custom policy
mcp-shield dashboard --policy my_policy.json
```

## 💡 Design Philosophy & Roadmap

### Design Principles

1. **Zero Dependency Principle** — Only use Python standard library to ensure direct execution in any Python environment
2. **Defense in Depth** — Four security engine layers work together for comprehensive protection from network to application layer
3. **Declarative Configuration** — Security policies declared via JSON files with inheritance and override support
4. **Observability** — Real-time monitoring and multi-format reports make security posture clear at a glance

### Roadmap

- [ ] 🔌 **MCP Proxy Mode** — Transparent traffic interception and analysis as MCP proxy middleware
- [ ] 📡 **WebSocket Support** — Real-time security alert push to Webhook/Slack/Lark
- [ ] 🧠 **AI-Enhanced Detection** — LLM-powered intelligent threat analysis
- [ ] 📦 **PyPI Release** — One-click install via `pip install mcp-shield`
- [ ] 🔄 **Hot Rule Reload** — Dynamic rule loading/unloading at runtime without restart
- [ ] 🌐 **Web Management UI** — Browser-based security management panel

## 📦 Installation & Deployment

```bash
# Method 1: Git Clone (Recommended)
git clone https://github.com/gitstq/MCPShield-CLI.git
cd MCPShield-CLI
pip install -e .

# Method 2: Direct Execution
git clone https://github.com/gitstq/MCPShield-CLI.git
cd MCPShield-CLI
python -m mcp_shield.cli <command>

# Method 3: Use as a Library
from mcp_shield.engine.analyzer import MCPAnalyzer
from mcp_shield.rules.engine import RuleEngine
```

### Running Tests

```bash
cd MCPShield-CLI
python -m unittest discover tests/ -v
```

## 🤝 Contributing

Contributions of all forms are welcome! Please follow this workflow:

1. **Fork** this repository
2. Create a feature branch: `git checkout -b feat/your-feature`
3. Commit changes: `git commit -m "feat: add new feature"`
4. Push branch: `git push origin feat/your-feature`
5. Submit a **Pull Request**

**Commit Convention:**
- `feat:` New feature
- `fix:` Bug fix
- `docs:` Documentation update
- `refactor:` Code refactoring
- `test:` Test related
- `chore:` Build/toolchain related

## 📄 License

This project is licensed under the [MIT License](LICENSE).

---

<p align="center">
  <sub>Built with ❤️ by <a href="https://github.com/gitstq">gitstq</a> | Inspired by the MCP Protocol Security Community</sub>
</p>
