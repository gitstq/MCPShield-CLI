"""
安全规则引擎

提供规则定义、管理和评估的核心框架。
支持规则优先级、启用/禁用、内置默认规则集。
"""

import time
from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from enum import Enum, auto
from typing import Any, Dict, List, Optional

from ..utils.logger import ColorLogger


class RulePriority(Enum):
    """规则优先级枚举，数值越大优先级越高。"""
    LOW = 1
    MEDIUM = 5
    HIGH = 10
    CRITICAL = 20


class RuleAction(Enum):
    """规则触发后的动作。"""
    ALLOW = "allow"
    WARN = "warn"
    BLOCK = "block"
    LOG = "log"


@dataclass
class RuleResult:
    """规则评估结果。"""
    rule_id: str = ""
    rule_name: str = ""
    matched: bool = False
    action: RuleAction = RuleAction.LOG
    severity: str = "info"
    message: str = ""
    details: Dict[str, Any] = field(default_factory=dict)
    timestamp: float = field(default_factory=time.time)

    def to_dict(self) -> Dict[str, Any]:
        """转换为字典格式。"""
        return {
            "rule_id": self.rule_id,
            "rule_name": self.rule_name,
            "matched": self.matched,
            "action": self.action.value,
            "severity": self.severity,
            "message": self.message,
            "details": self.details,
            "timestamp": self.timestamp,
        }


class Rule(ABC):
    """安全规则基类。

    所有安全规则必须继承此类并实现evaluate方法。
    """

    def __init__(
        self,
        rule_id: str,
        name: str,
        description: str = "",
        priority: RulePriority = RulePriority.MEDIUM,
        action: RuleAction = RuleAction.WARN,
        enabled: bool = True,
    ) -> None:
        """初始化规则。

        Args:
            rule_id: 规则唯一标识
            name: 规则名称
            description: 规则描述
            priority: 规则优先级
            action: 触发动作
            enabled: 是否启用
        """
        self.rule_id = rule_id
        self.name = name
        self.description = description
        self.priority = priority
        self.action = action
        self.enabled = enabled
        self.created_at = time.time()
        self.hit_count = 0

    @abstractmethod
    def evaluate(self, context: Dict[str, Any]) -> Optional[RuleResult]:
        """评估规则是否匹配。

        Args:
            context: 评估上下文，包含待检查的数据

        Returns:
            RuleResult如果规则匹配，否则返回None
        """
        raise NotImplementedError

    def to_dict(self) -> Dict[str, Any]:
        """转换为字典格式。"""
        return {
            "rule_id": self.rule_id,
            "name": self.name,
            "description": self.description,
            "priority": self.priority.name,
            "action": self.action.value,
            "enabled": self.enabled,
            "created_at": self.created_at,
            "hit_count": self.hit_count,
        }


class RuleEngine:
    """安全规则引擎。

    管理和评估安全规则，支持规则优先级排序和批量评估。
    """

    def __init__(self) -> None:
        """初始化规则引擎。"""
        self._rules: Dict[str, Rule] = {}
        self._logger = ColorLogger.get_logger("mcp-shield.rules")

    def add_rule(self, rule: Rule) -> None:
        """添加安全规则。

        Args:
            rule: Rule实例
        """
        if rule.rule_id in self._rules:
            self._logger.warning(f"规则 '{rule.rule_id}' 已存在，将被覆盖")
        self._rules[rule.rule_id] = rule
        self._logger.debug(f"已添加规则: {rule.name} ({rule.rule_id})")

    def remove_rule(self, rule_id: str) -> bool:
        """移除安全规则。

        Args:
            rule_id: 规则ID

        Returns:
            是否成功移除
        """
        if rule_id in self._rules:
            removed = self._rules.pop(rule_id)
            self._logger.debug(f"已移除规则: {removed.name} ({rule_id})")
            return True
        return False

    def get_rule(self, rule_id: str) -> Optional[Rule]:
        """获取指定规则。

        Args:
            rule_id: 规则ID

        Returns:
            Rule实例或None
        """
        return self._rules.get(rule_id)

    def enable_rule(self, rule_id: str) -> bool:
        """启用规则。

        Args:
            rule_id: 规则ID

        Returns:
            是否成功启用
        """
        rule = self._rules.get(rule_id)
        if rule:
            rule.enabled = True
            return True
        return False

    def disable_rule(self, rule_id: str) -> bool:
        """禁用规则。

        Args:
            rule_id: 规则ID

        Returns:
            是否成功禁用
        """
        rule = self._rules.get(rule_id)
        if rule:
            rule.enabled = False
            return True
        return False

    def evaluate(self, context: Dict[str, Any]) -> List[RuleResult]:
        """评估所有已启用的规则。

        Args:
            context: 评估上下文

        Returns:
            匹配的规则结果列表（按优先级排序）
        """
        results = []

        # 按优先级排序
        sorted_rules = sorted(
            self._rules.values(),
            key=lambda r: r.priority.value,
            reverse=True,
        )

        for rule in sorted_rules:
            if not rule.enabled:
                continue
            try:
                result = rule.evaluate(context)
                if result is not None and result.matched:
                    rule.hit_count += 1
                    results.append(result)
            except Exception as e:
                self._logger.error(f"规则 '{rule.name}' 评估异常: {e}")

        return results

    def list_rules(
        self,
        enabled_only: bool = False,
        rule_type: Optional[str] = None,
    ) -> List[Dict[str, Any]]:
        """列出所有规则。

        Args:
            enabled_only: 是否只显示已启用的规则
            rule_type: 按类型过滤

        Returns:
            规则信息字典列表
        """
        rules = []
        for rule in self._rules.values():
            if enabled_only and not rule.enabled:
                continue
            rule_info = rule.to_dict()
            rules.append(rule_info)
        return rules

    def get_rule_count(self) -> Dict[str, int]:
        """获取规则统计。

        Returns:
            规则数量统计字典
        """
        total = len(self._rules)
        enabled = sum(1 for r in self._rules.values() if r.enabled)
        disabled = total - enabled
        return {
            "total": total,
            "enabled": enabled,
            "disabled": disabled,
        }

    def load_default_rules(self) -> None:
        """加载内置默认规则集。"""
        from .outbound import OutboundRule
        from .dlp import DLPRule
        from .ssrf import SSRFRule
        from .prompt_inject import PromptInjectRule

        # 出站控制规则
        outbound_rule = OutboundRule(
            rule_id="outbound-default",
            name="默认出站控制",
            description="检测对内网地址和云元数据的访问",
        )
        self.add_rule(outbound_rule)

        # DLP规则
        dlp_rule = DLPRule(
            rule_id="dlp-default",
            name="默认数据防泄漏",
            description="检测敏感数据泄露",
        )
        self.add_rule(dlp_rule)

        # SSRF规则
        ssrf_rule = SSRFRule(
            rule_id="ssrf-default",
            name="默认SSRF防护",
            description="检测SSRF攻击",
        )
        self.add_rule(ssrf_rule)

        # Prompt注入规则
        prompt_rule = PromptInjectRule(
            rule_id="prompt-inject-default",
            name="默认Prompt注入检测",
            description="检测Prompt注入攻击",
        )
        self.add_rule(prompt_rule)

        self._logger.info(f"已加载 {len(self._rules)} 条默认规则")
