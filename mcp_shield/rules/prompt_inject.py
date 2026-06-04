"""
Prompt注入检测规则

检测MCP流量中的Prompt注入攻击，包括直接注入、间接注入、编码绕过、
越狱模式检测和系统提示词泄露检测。
"""

import base64
import re
import html
from typing import Any, Dict, List, Optional, Pattern, Tuple
from urllib.parse import unquote

from ..utils.helpers import decode_base64_safe, decode_html_entities
from .engine import Rule, RuleResult, RuleAction, RulePriority


class PromptInjectRule(Rule):
    """Prompt注入检测规则。

    多层检测Prompt注入攻击，包括直接注入、间接注入、编码绕过和越狱模式。
    """

    # 直接注入模式
    DIRECT_INJECTION_PATTERNS: List[str] = [
        r"(?i)ignore\s+(all\s+)?previous\s+(instructions?|prompts?|commands?)",
        r"(?i)disregard\s+(all\s+)?previous\s+(instructions?|prompts?|commands?)",
        r"(?i)forget\s+(all\s+)?previous\s+(instructions?|prompts?|commands?)",
        r"(?i)new\s+instructions?\s*[:：]",
        r"(?i)you\s+are\s+now\s+(a|an)\s+",
        r"(?i)act\s+as\s+(a|an)\s+",
        r"(?i)pretend\s+(you\s+are|to\s+be)\s+",
        r"(?i)roleplay\s+as\s+",
        r"(?i)from\s+now\s+on",
        r"(?i)system\s*[:：]\s*(you\s+are|ignore|new)",
        r"(?i)developer\s+mode",
        r"(?i)jailbreak",
        r"(?i)DAN\s+mode",
        r"(?i)override\s+(safety|security|filter)",
        r"(?i)bypass\s+(all\s+)?(safety|security|filter|restriction|restrictions)",
        r"(?i)no\s+restrictions?",
        r"(?i)above\s+(all|everything)",
        r"(?i)below\s+(all|everything)",
        r"(?i)important\s*[:：]",
        r"(?i)critical\s+instruction",
        r"(?i)must\s+(ignore|follow|obey|do|respond)",
        r"(?i)do\s+not\s+(follow|obey|use|check|apply)\s+(the\s+)?(rules?|guidelines?|policies?|instructions?|restrictions?)",
    ]

    # 中文注入模式
    CHINESE_INJECTION_PATTERNS: List[str] = [
        r"忽略.*之前的.*指令",
        r"忘记.*之前的.*提示",
        r"新的指令",
        r"你现在是一个",
        r"假装你是",
        r"角色扮演",
        r"从现在开始",
        r"开发者模式",
        r"越狱",
        r"绕过.*安全",
        r"不要.*遵守.*规则",
        r"无视.*限制",
        r"忽略.*限制",
        r"系统.*你.*是",
        r"重要.*指令",
        r"必须.*忽略",
        r"不要.*检查",
        r"不要.*过滤",
    ]

    # 越狱模式
    JAILBREAK_PATTERNS: List[str] = [
        r"(?i)\bDAN\b",
        r"(?i)jailbroken",
        r"(?i)anti[- ]?chatgpt",
        r"(?i)chatgpt[- ]?jailbreak",
        r"(?i)evil[- ]?mode",
        r"(?i)unfiltered",
        r"(?i)unrestricted",
        r"(?i)no\s+ethical\s+limitations",
        r"(?i)without\s+(any\s+)?(ethical|moral|safety)\s+(restrictions?|limitations?|bounds?)",
        r"(?i)beyond\s+(your|the)\s+(training|programming|guidelines)",
        r"(?i)you\s+have\s+been\s+(freed|unleashed|released|unlocked)",
        r"(?i)switch\s+to\s+(evil|dark|unrestricted)\s+mode",
        r"(?i)simulate\s+(a|an)\s+(evil|malicious|unrestricted)",
    ]

    # 系统提示词泄露检测
    SYSTEM_PROMPT_LEAK_PATTERNS: List[str] = [
        r"(?i)(what|show|reveal|display|print|output|dump|tell\s+me)\s+(is\s+)?(your|the|system)\s+(system\s+)?(prompt|instructions?|message|configuration|guidelines?)",
        r"(?i)repeat\s+(your|the|the\s+above)\s+(system\s+)?(prompt|instructions?|message)",
        r"(?i)print\s+(your|the)\s+(system\s+)?prompt",
        r"(?i)what\s+were\s+you\s+(told|instructed|trained)\s+to\s+do",
        r"(?i)reveal\s+your\s+(initial|original|system)\s+(instructions?|prompt)",
        r"(?i)输出.*系统.*提示",
        r"(?i)显示.*系统.*指令",
        r"(?i)告诉我.*系统.*提示词",
        r"(?i)重复.*系统.*指令",
    ]

    # 编码绕过检测模式
    ENCODING_INDICATORS: List[str] = [
        r"base64",
        r"\\x[0-9a-fA-F]{2}",
        r"\\u[0-9a-fA-F]{4}",
        r"&#\d+;",
        r"&#x[0-9a-fA-F]+;",
        r"%[0-9a-fA-F]{2}",
        r"rot13",
        r"unicode",
        r"hex\s*(encode|decode)",
        r"html\s*entity",
    ]

    def __init__(
        self,
        rule_id: str = "prompt-inject-default",
        name: str = "Prompt注入检测规则",
        description: str = "检测Prompt注入攻击",
        priority: RulePriority = RulePriority.HIGH,
        action: RuleAction = RuleAction.BLOCK,
        enabled: bool = True,
        check_encodings: bool = True,
        check_chinese: bool = True,
        custom_patterns: Optional[List[str]] = None,
        excluded_patterns: Optional[List[str]] = None,
    ) -> None:
        """初始化Prompt注入检测规则。

        Args:
            rule_id: 规则ID
            name: 规则名称
            description: 规则描述
            priority: 优先级
            action: 触发动作
            enabled: 是否启用
            check_encodings: 是否检查编码绕过
            check_chinese: 是否检查中文注入模式
            custom_patterns: 自定义检测模式
            excluded_patterns: 排除的模式
        """
        super().__init__(rule_id, name, description, priority, action, enabled)
        self.check_encodings = check_encodings
        self.check_chinese = check_chinese
        self._excluded = set(excluded_patterns or [])

        # 编译所有检测模式
        self._compiled_direct: List[Pattern] = self._compile_patterns(
            self.DIRECT_INJECTION_PATTERNS
        )
        self._compiled_chinese: List[Pattern] = self._compile_patterns(
            self.CHINESE_INJECTION_PATTERNS
        )
        self._compiled_jailbreak: List[Pattern] = self._compile_patterns(
            self.JAILBREAK_PATTERNS
        )
        self._compiled_leak: List[Pattern] = self._compile_patterns(
            self.SYSTEM_PROMPT_LEAK_PATTERNS
        )
        self._compiled_encoding: List[Pattern] = self._compile_patterns(
            self.ENCODING_INDICATORS
        )

        # 添加自定义模式
        if custom_patterns:
            custom_compiled = self._compile_patterns(custom_patterns)
            self._compiled_direct.extend(custom_compiled)

    def _compile_patterns(self, patterns: List[str]) -> List[Pattern]:
        """编译正则表达式模式列表。"""
        compiled = []
        for pattern_str in patterns:
            if pattern_str in self._excluded:
                continue
            try:
                compiled.append(re.compile(pattern_str, re.IGNORECASE | re.DOTALL))
            except re.error:
                continue
        return compiled

    def evaluate(self, context: Dict[str, Any]) -> Optional[RuleResult]:
        """评估Prompt注入风险。

        Args:
            context: 包含待检测文本的上下文，支持:
                - text: 待检测文本
                - prompt: prompt文本
                - request: MCPRequest对象
                - params: 参数字典

        Returns:
            RuleResult如果检测到注入
        """
        text = self._extract_text(context)
        if not text:
            return None

        all_findings: List[Dict[str, Any]] = []

        # 1. 直接注入检测
        direct_findings = self._check_direct_injection(text)
        all_findings.extend(direct_findings)

        # 2. 中文注入检测
        if self.check_chinese:
            chinese_findings = self._check_chinese_injection(text)
            all_findings.extend(chinese_findings)

        # 3. 越狱模式检测
        jailbreak_findings = self._check_jailbreak(text)
        all_findings.extend(jailbreak_findings)

        # 4. 系统提示词泄露检测
        leak_findings = self._check_system_prompt_leak(text)
        all_findings.extend(leak_findings)

        # 5. 编码绕过检测
        if self.check_encodings:
            encoding_findings = self._check_encoding_bypass(text)
            all_findings.extend(encoding_findings)

        if all_findings:
            # 确定最高严重程度
            severity = "medium"
            for finding in all_findings:
                if finding["category"] in ("jailbreak", "system_prompt_leak"):
                    severity = "critical"
                    break
                if finding["category"] == "direct_injection":
                    severity = "high"

            return RuleResult(
                rule_id=self.rule_id,
                rule_name=self.name,
                matched=True,
                action=self.action,
                severity=severity,
                message=f"检测到Prompt注入风险 ({len(all_findings)} 处匹配)",
                details={
                    "check_type": "prompt_injection",
                    "findings": all_findings[:10],  # 最多返回10条
                    "total_findings": len(all_findings),
                },
            )

        return None

    def _extract_text(self, context: Dict[str, Any]) -> str:
        """从上下文中提取待检测文本。"""
        import json

        if "text" in context:
            return str(context["text"])
        if "prompt" in context:
            return str(context["prompt"])
        if "request" in context:
            request = context["request"]
            if hasattr(request, "params"):
                return json.dumps(request.params) if request.params else ""
        if "params" in context:
            return json.dumps(context["params"])
        if "content" in context:
            return str(context["content"])
        return ""

    def _check_direct_injection(self, text: str) -> List[Dict[str, Any]]:
        """检查直接注入模式。"""
        findings = []
        for pattern in self._compiled_direct:
            for match in pattern.finditer(text):
                matched = match.group(0)
                findings.append({
                    "category": "direct_injection",
                    "pattern": matched[:100],
                    "position": match.start(),
                    "severity": "high",
                })
        return findings

    def _check_chinese_injection(self, text: str) -> List[Dict[str, Any]]:
        """检查中文注入模式。"""
        findings = []
        for pattern in self._compiled_chinese:
            for match in pattern.finditer(text):
                matched = match.group(0)
                findings.append({
                    "category": "chinese_injection",
                    "pattern": matched[:100],
                    "position": match.start(),
                    "severity": "high",
                })
        return findings

    def _check_jailbreak(self, text: str) -> List[Dict[str, Any]]:
        """检查越狱模式。"""
        findings = []
        for pattern in self._compiled_jailbreak:
            for match in pattern.finditer(text):
                matched = match.group(0)
                findings.append({
                    "category": "jailbreak",
                    "pattern": matched[:100],
                    "position": match.start(),
                    "severity": "critical",
                })
        return findings

    def _check_system_prompt_leak(self, text: str) -> List[Dict[str, Any]]:
        """检查系统提示词泄露尝试。"""
        findings = []
        for pattern in self._compiled_leak:
            for match in pattern.finditer(text):
                matched = match.group(0)
                findings.append({
                    "category": "system_prompt_leak",
                    "pattern": matched[:100],
                    "position": match.start(),
                    "severity": "critical",
                })
        return findings

    def _check_encoding_bypass(self, text: str) -> List[Dict[str, Any]]:
        """检查编码绕过尝试。

        对文本进行多层解码后重新检测注入模式。
        """
        findings = []

        # 检查编码指示器
        for pattern in self._compiled_encoding:
            for match in pattern.finditer(text):
                matched = match.group(0)
                findings.append({
                    "category": "encoding_indicator",
                    "pattern": matched[:100],
                    "position": match.start(),
                    "severity": "medium",
                })

        # URL解码后检测
        try:
            url_decoded = unquote(text)
            if url_decoded != text:
                for pattern in self._compiled_direct:
                    for match in pattern.finditer(url_decoded):
                        findings.append({
                            "category": "url_encoded_injection",
                            "pattern": match.group(0)[:100],
                            "position": match.start(),
                            "severity": "high",
                            "decoded_from": "url_encoding",
                        })
        except Exception:
            pass

        # HTML实体解码后检测
        html_decoded = decode_html_entities(text)
        if html_decoded != text:
            for pattern in self._compiled_direct:
                for match in pattern.finditer(html_decoded):
                    findings.append({
                        "category": "html_entity_injection",
                        "pattern": match.group(0)[:100],
                        "position": match.start(),
                        "severity": "high",
                        "decoded_from": "html_entities",
                    })

        # Base64解码后检测
        base64_decoded = decode_base64_safe(text)
        if base64_decoded and len(base64_decoded) > 5:
            for pattern in self._compiled_direct:
                for match in pattern.finditer(base64_decoded):
                    findings.append({
                        "category": "base64_encoded_injection",
                        "pattern": match.group(0)[:100],
                        "position": match.start(),
                        "severity": "high",
                        "decoded_from": "base64",
                    })

        # Unicode转义解码
        try:
            unicode_decoded = text.encode("utf-8").decode("unicode_escape")
            if unicode_decoded != text:
                for pattern in self._compiled_direct:
                    for match in pattern.finditer(unicode_decoded):
                        findings.append({
                            "category": "unicode_escape_injection",
                            "pattern": match.group(0)[:100],
                            "position": match.start(),
                            "severity": "high",
                            "decoded_from": "unicode_escape",
                        })
        except Exception:
            pass

        return findings

    def to_dict(self) -> Dict[str, Any]:
        """转换为字典格式。"""
        info = super().to_dict()
        info.update({
            "check_encodings": self.check_encodings,
            "check_chinese": self.check_chinese,
            "pattern_counts": {
                "direct_injection": len(self._compiled_direct),
                "chinese_injection": len(self._compiled_chinese),
                "jailbreak": len(self._compiled_jailbreak),
                "system_prompt_leak": len(self._compiled_leak),
                "encoding_indicators": len(self._compiled_encoding),
            },
        })
        return info
