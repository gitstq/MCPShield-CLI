"""
数据防泄漏规则 (DLP)

检测MCP流量中的敏感数据泄露，包括API Key、密码、Token、邮箱、手机号、身份证号等。
"""

import re
from typing import Any, Dict, List, Optional, Pattern

from .engine import Rule, RuleResult, RuleAction, RulePriority


class DLPRule(Rule):
    """数据防泄漏规则。

    使用正则表达式模式检测MCP流量中的敏感数据。
    """

    # 预定义的敏感数据模式
    DEFAULT_PATTERNS: Dict[str, Dict[str, Any]] = {
        "api_key": {
            "patterns": [
                r"(?i)(?:api[_\-]?key|apikey|api[_\-]?secret)\s*[=:]\s*['\"]?([A-Za-z0-9_\-]{20,})['\"]?",
                r"(?i)(?:sk|pk|rk|tk)[_-][A-Za-z0-9]{32,}",
                r"(?i)ghp_[A-Za-z0-9]{36}",  # GitHub PAT
                r"(?i)gho_[A-Za-z0-9]{36}",  # GitHub OAuth
                r"(?i)ghu_[A-Za-z0-9]{36}",  # GitHub User
                r"(?i)ghs_[A-Za-z0-9]{36}",  # GitHub App
                r"(?i)glpat-[A-Za-z0-9\-]{20,}",  # GitLab PAT
                r"(?i)xox[bpas]-[A-Za-z0-9\-]{10,}",  # Slack Token
                r"(?i)AKIA[A-Z0-9]{16}",  # AWS Access Key
            ],
            "severity": "critical",
            "description": "API密钥",
        },
        "password": {
            "patterns": [
                r"(?i)(?:password|passwd|pwd)\s*[=:]\s*['\"]?([^\s'\"]{6,})['\"]?",
                r"(?i)(?:密码|口令)\s*[：:=]\s*['\"]?([^\s'\"]{4,})['\"]?",
            ],
            "severity": "critical",
            "description": "密码",
        },
        "token": {
            "patterns": [
                r"(?i)(?:bearer|token|access[_\-]?token|auth[_\-]?token)\s*[=:]\s*['\"]?([A-Za-z0-9_\-\.]{20,})['\"]?",
                r"(?i)eyJ[A-Za-z0-9_\-]*\.eyJ[A-Za-z0-9_\-]*\.[A-Za-z0-9_\-]*",  # JWT
                r"(?i)eyJhbGci[A-Za-z0-9_\-]*\.[A-Za-z0-9_\-]*\.[A-Za-z0-9_\-]*",  # JWT (short)
            ],
            "severity": "high",
            "description": "认证Token",
        },
        "private_key": {
            "patterns": [
                r"-----BEGIN[A-Z ]*PRIVATE KEY-----",
                r"-----BEGIN RSA PRIVATE KEY-----",
                r"-----BEGIN EC PRIVATE KEY-----",
                r"-----BEGIN OPENSSH PRIVATE KEY-----",
            ],
            "severity": "critical",
            "description": "私钥",
        },
        "email": {
            "patterns": [
                r"\b[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Z|a-z]{2,}\b",
            ],
            "severity": "low",
            "description": "邮箱地址",
        },
        "phone_cn": {
            "patterns": [
                r"\b1[3-9]\d{9}\b",
                r"(?i)(?:手机|电话|mobile|phone)\s*[：:=]\s*['\"]?(1[3-9]\d{9})['\"]?",
            ],
            "severity": "medium",
            "description": "中国手机号",
        },
        "id_card_cn": {
            "patterns": [
                r"\b\d{17}[\dXx]\b",
                r"(?i)(?:身份证|id[_\-]?card)\s*[：:=]\s*['\"]?(\d{17}[\dXx])['\"]?",
            ],
            "severity": "high",
            "description": "中国身份证号",
        },
        "database_url": {
            "patterns": [
                r"(?i)(?:mysql|postgres|postgresql|mongodb|redis|sqlite)://[^\s'\"]+",
            ],
            "severity": "critical",
            "description": "数据库连接字符串",
        },
        "connection_string": {
            "patterns": [
                r"(?i)(?:mongodb\+srv|amqp|redis|ftp|sftp)://[^\s'\"]+",
            ],
            "severity": "high",
            "description": "连接字符串",
        },
    }

    def __init__(
        self,
        rule_id: str = "dlp-default",
        name: str = "数据防泄漏规则",
        description: str = "检测MCP流量中的敏感数据泄露",
        priority: RulePriority = RulePriority.HIGH,
        action: RuleAction = RuleAction.BLOCK,
        enabled: bool = True,
        custom_patterns: Optional[Dict[str, List[str]]] = None,
        custom_sensitive_words: Optional[List[str]] = None,
        excluded_patterns: Optional[List[str]] = None,
    ) -> None:
        """初始化DLP规则。

        Args:
            rule_id: 规则ID
            name: 规则名称
            description: 规则描述
            priority: 优先级
            action: 触发动作
            enabled: 是否启用
            custom_patterns: 自定义检测模式
            custom_sensitive_words: 自定义敏感词
            excluded_patterns: 排除的模式名称
        """
        super().__init__(rule_id, name, description, priority, action, enabled)
        self._compiled_patterns: Dict[str, List[Pattern]] = {}
        self._custom_sensitive_words: List[str] = custom_sensitive_words or []
        self._excluded_patterns: set = set(excluded_patterns or [])
        self._compile_patterns()

        # 添加自定义模式
        if custom_patterns:
            for name, patterns in custom_patterns.items():
                for pattern_str in patterns:
                    self._add_pattern(name, pattern_str, "medium", f"自定义模式: {name}")

    def _compile_patterns(self) -> None:
        """编译所有正则表达式模式。"""
        for category, config in self.DEFAULT_PATTERNS.items():
            if category in self._excluded_patterns:
                continue
            compiled = []
            for pattern_str in config["patterns"]:
                try:
                    compiled.append(re.compile(pattern_str))
                except re.error:
                    continue
            if compiled:
                self._compiled_patterns[category] = compiled

    def _add_pattern(
        self,
        category: str,
        pattern_str: str,
        severity: str,
        description: str,
    ) -> None:
        """添加自定义检测模式。"""
        try:
            compiled = re.compile(pattern_str)
            if category not in self._compiled_patterns:
                self._compiled_patterns[category] = []
            self._compiled_patterns[category].append(compiled)
        except re.error:
            pass

    def evaluate(self, context: Dict[str, Any]) -> Optional[RuleResult]:
        """评估上下文中的敏感数据。

        Args:
            context: 包含待检测文本的上下文，支持以下字段:
                - text: 待检测的文本
                - request: MCPRequest对象
                - response: MCPResponse对象
                - params: 参数字典

        Returns:
            RuleResult如果检测到敏感数据
        """
        # 提取待检测文本
        text = self._extract_text(context)
        if not text:
            return None

        # 检测敏感数据
        findings = self._scan_text(text)
        if findings:
            max_severity = max(
                self.DEFAULT_PATTERNS.get(f[0], {}).get("severity", "medium")
                for f in findings
                if f[0] in self.DEFAULT_PATTERNS
            ) if any(f[0] in self.DEFAULT_PATTERNS for f in findings) else "medium"

            # 检查自定义模式
            for f in findings:
                if f[0] not in self.DEFAULT_PATTERNS:
                    max_severity = "medium"

            return RuleResult(
                rule_id=self.rule_id,
                rule_name=self.name,
                matched=True,
                action=self.action,
                severity=max_severity,
                message=f"检测到 {len(findings)} 处敏感数据泄露",
                details={
                    "check_type": "dlp",
                    "findings": [
                        {
                            "category": f[0],
                            "description": self.DEFAULT_PATTERNS.get(
                                f[0], {}
                            ).get("description", f[0]),
                            "match": f[1][:50] + "..." if len(f[1]) > 50 else f[1],
                            "severity": self.DEFAULT_PATTERNS.get(
                                f[0], {}
                            ).get("severity", "medium"),
                        }
                        for f in findings
                    ],
                    "total_findings": len(findings),
                },
            )

        # 检查自定义敏感词
        sensitive_word_findings = self._check_sensitive_words(text)
        if sensitive_word_findings:
            return RuleResult(
                rule_id=self.rule_id,
                rule_name=self.name,
                matched=True,
                action=self.action,
                severity="medium",
                message=f"检测到 {len(sensitive_word_findings)} 处敏感词",
                details={
                    "check_type": "dlp_sensitive_words",
                    "findings": sensitive_word_findings,
                },
            )

        return None

    def _extract_text(self, context: Dict[str, Any]) -> str:
        """从上下文中提取待检测文本。"""
        import json

        # 直接文本
        if "text" in context:
            return str(context["text"])

        # 从请求中提取
        if "request" in context:
            request = context["request"]
            if hasattr(request, "params"):
                return json.dumps(request.params) if request.params else ""

        # 从参数中提取
        if "params" in context:
            return json.dumps(context["params"])

        # 从响应中提取
        if "response" in context:
            response = context["response"]
            if hasattr(response, "result"):
                return json.dumps(response.result) if response.result else ""

        # 从content字段提取
        if "content" in context:
            return str(context["content"])

        return ""

    def _scan_text(self, text: str) -> List[tuple]:
        """扫描文本中的敏感数据。

        Returns:
            匹配结果列表 [(category, matched_text), ...]
        """
        findings = []
        seen_matches = set()

        for category, patterns in self._compiled_patterns.items():
            for pattern in patterns:
                for match in pattern.finditer(text):
                    matched_text = match.group(0)
                    # 避免重复报告同一位置的匹配
                    match_key = (category, match.start(), match.end())
                    if match_key not in seen_matches:
                        seen_matches.add(match_key)
                        findings.append((category, matched_text))

        return findings

    def _check_sensitive_words(self, text: str) -> List[Dict[str, Any]]:
        """检查自定义敏感词。

        Returns:
            匹配结果列表
        """
        findings = []
        text_lower = text.lower()
        for word in self._custom_sensitive_words:
            if word.lower() in text_lower:
                findings.append({
                    "word": word,
                    "context": self._get_context(text, word),
                })
        return findings

    def _get_context(self, text: str, keyword: str, context_size: int = 20) -> str:
        """获取关键词周围的上下文。"""
        idx = text.lower().find(keyword.lower())
        if idx == -1:
            return ""
        start = max(0, idx - context_size)
        end = min(len(text), idx + len(keyword) + context_size)
        return text[start:end]

    def add_sensitive_word(self, word: str) -> None:
        """添加自定义敏感词。

        Args:
            word: 敏感词
        """
        if word not in self._custom_sensitive_words:
            self._custom_sensitive_words.append(word)

    def remove_sensitive_word(self, word: str) -> bool:
        """移除自定义敏感词。

        Args:
            word: 敏感词

        Returns:
            是否成功移除
        """
        if word in self._custom_sensitive_words:
            self._custom_sensitive_words.remove(word)
            return True
        return False

    def get_pattern_categories(self) -> List[str]:
        """获取所有检测模式类别。

        Returns:
            类别名称列表
        """
        return list(self._compiled_patterns.keys())

    def to_dict(self) -> Dict[str, Any]:
        """转换为字典格式。"""
        info = super().to_dict()
        info.update({
            "pattern_categories": self.get_pattern_categories(),
            "custom_sensitive_words": self._custom_sensitive_words,
            "excluded_patterns": sorted(self._excluded_patterns),
        })
        return info
