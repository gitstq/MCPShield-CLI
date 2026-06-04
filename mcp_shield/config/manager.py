"""
策略配置管理器

使用JSON格式管理MCPShield安全策略配置。
支持配置加载、保存、验证、合并和策略继承。
"""

import copy
import json
import os
import time
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional

from ..utils.logger import ColorLogger
from ..utils.helpers import safe_json_loads


@dataclass
class ValidationResult:
    """配置验证结果。"""
    valid: bool = True
    errors: List[str] = field(default_factory=list)
    warnings: List[str] = field(default_factory=list)

    def to_dict(self) -> Dict[str, Any]:
        """转换为字典格式。"""
        return {
            "valid": self.valid,
            "errors": self.errors,
            "warnings": self.warnings,
        }


@dataclass
class PolicyConfig:
    """安全策略配置数据类。"""
    name: str = "default"
    version: str = "1.0"
    description: str = ""
    outbound: Dict[str, Any] = field(default_factory=dict)
    dlp: Dict[str, Any] = field(default_factory=dict)
    ssrf: Dict[str, Any] = field(default_factory=dict)
    prompt_injection: Dict[str, Any] = field(default_factory=dict)
    monitor: Dict[str, Any] = field(default_factory=dict)
    report: Dict[str, Any] = field(default_factory=dict)
    custom_rules: List[Dict[str, Any]] = field(default_factory=list)
    metadata: Dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> Dict[str, Any]:
        """转换为字典格式。"""
        return {
            "name": self.name,
            "version": self.version,
            "description": self.description,
            "outbound": self.outbound,
            "dlp": self.dlp,
            "ssrf": self.ssrf,
            "prompt_injection": self.prompt_injection,
            "monitor": self.monitor,
            "report": self.report,
            "custom_rules": self.custom_rules,
            "metadata": self.metadata,
        }

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "PolicyConfig":
        """从字典创建配置。"""
        return cls(
            name=data.get("name", "default"),
            version=data.get("version", "1.0"),
            description=data.get("description", ""),
            outbound=data.get("outbound", {}),
            dlp=data.get("dlp", {}),
            ssrf=data.get("ssrf", {}),
            prompt_injection=data.get("prompt_injection", {}),
            monitor=data.get("monitor", {}),
            report=data.get("report", {}),
            custom_rules=data.get("custom_rules", []),
            metadata=data.get("metadata", {}),
        )


class ConfigManager:
    """策略配置管理器。

    管理MCPShield安全策略的加载、保存、验证和合并。
    """

    # 默认策略模板
    DEFAULT_POLICY: Dict[str, Any] = {
        "name": "default",
        "version": "1.0",
        "description": "MCPShield默认安全策略",
        "outbound": {
            "enabled": True,
            "blocked_ports": [22, 23, 25, 445, 3306, 5432, 6379, 27017],
            "allowed_ports": [80, 443, 8080, 8443],
            "blocked_schemes": ["ftp", "sftp", "telnet", "gopher", "file", "data"],
            "domain_whitelist": [],
            "domain_blacklist": [],
            "allow_private_ip": False,
            "allow_loopback": False,
        },
        "dlp": {
            "enabled": True,
            "detect_api_keys": True,
            "detect_passwords": True,
            "detect_tokens": True,
            "detect_private_keys": True,
            "detect_emails": True,
            "detect_phones": True,
            "detect_id_cards": True,
            "detect_database_urls": True,
            "custom_sensitive_words": [],
            "excluded_patterns": [],
        },
        "ssrf": {
            "enabled": True,
            "allow_private": False,
            "allow_metadata": False,
            "allow_loopback": False,
            "block_dangerous_schemes": True,
            "custom_blocked_hosts": [],
            "custom_blocked_ranges": [],
        },
        "prompt_injection": {
            "enabled": True,
            "check_direct_injection": True,
            "check_chinese_injection": True,
            "check_jailbreak": True,
            "check_system_prompt_leak": True,
            "check_encoding_bypass": True,
            "custom_patterns": [],
            "excluded_patterns": [],
        },
        "monitor": {
            "enabled": True,
            "log_level": "INFO",
            "log_file": "",
            "max_history": 1000,
            "alert_threshold": 5,
        },
        "report": {
            "default_format": "json",
            "include_details": True,
            "include_recommendations": True,
            "output_dir": "",
        },
        "custom_rules": [],
        "metadata": {
            "created_at": "",
            "updated_at": "",
            "author": "",
        },
    }

    def __init__(self, config_dir: Optional[str] = None) -> None:
        """初始化配置管理器。

        Args:
            config_dir: 配置文件目录路径
        """
        self._config_dir = config_dir or ""
        self._logger = ColorLogger.get_logger("mcp-shield.config")
        self._configs: Dict[str, PolicyConfig] = {}
        self._load_default()

    def _load_default(self) -> None:
        """加载默认配置。"""
        default_data = copy.deepcopy(self.DEFAULT_POLICY)
        default_data["metadata"]["created_at"] = time.strftime("%Y-%m-%d %H:%M:%S")
        self._configs["default"] = PolicyConfig.from_dict(default_data)

    def load_config(self, path: str) -> PolicyConfig:
        """从JSON文件加载配置。

        Args:
            path: 配置文件路径

        Returns:
            PolicyConfig配置对象

        Raises:
            FileNotFoundError: 配置文件不存在
            json.JSONDecodeError: 配置文件格式错误
        """
        if not os.path.exists(path):
            raise FileNotFoundError(f"配置文件不存在: {path}")

        with open(path, "r", encoding="utf-8") as f:
            data = json.load(f)

        # 验证配置
        validation = self.validate_config(data)
        if not validation.valid:
            for error in validation.errors:
                self._logger.error(f"配置验证错误: {error}")
            raise ValueError(f"配置验证失败: {', '.join(validation.errors)}")

        for warning in validation.warnings:
            self._logger.warning(f"配置警告: {warning}")

        config = PolicyConfig.from_dict(data)
        config_name = config.name or os.path.splitext(os.path.basename(path))[0]
        self._configs[config_name] = config

        self._logger.info(f"已加载配置: {config_name} ({path})")
        return config

    def save_config(self, config: PolicyConfig, path: str) -> None:
        """保存配置到JSON文件。

        Args:
            config: PolicyConfig配置对象
            path: 输出文件路径
        """
        data = config.to_dict()
        data["metadata"]["updated_at"] = time.strftime("%Y-%m-%d %H:%M:%S")

        # 确保目录存在
        output_dir = os.path.dirname(path)
        if output_dir:
            os.makedirs(output_dir, exist_ok=True)

        with open(path, "w", encoding="utf-8") as f:
            json.dump(data, f, indent=2, ensure_ascii=False)

        self._logger.info(f"配置已保存: {path}")

    def save_default_config(self, path: str) -> None:
        """保存默认配置到指定路径。

        Args:
            path: 输出文件路径
        """
        default_config = self._configs.get("default")
        if default_config:
            self.save_config(default_config, path)

    def validate_config(self, data: Dict[str, Any]) -> ValidationResult:
        """验证配置数据。

        Args:
            data: 配置数据字典

        Returns:
            ValidationResult验证结果
        """
        result = ValidationResult()

        if not isinstance(data, dict):
            result.valid = False
            result.errors.append("配置必须是JSON对象")
            return result

        # 验证必需字段
        required_fields = ["name", "version"]
        for field_name in required_fields:
            if field_name not in data:
                result.errors.append(f"缺少必需字段: {field_name}")
                result.valid = False

        # 验证outbound配置
        if "outbound" in data:
            outbound = data["outbound"]
            if not isinstance(outbound, dict):
                result.errors.append("outbound必须是对象")
                result.valid = False
            else:
                if "blocked_ports" in outbound:
                    if not isinstance(outbound["blocked_ports"], list):
                        result.errors.append("outbound.blocked_ports必须是数组")
                        result.valid = False
                    else:
                        for port in outbound["blocked_ports"]:
                            if not isinstance(port, int) or port < 1 or port > 65535:
                                result.errors.append(f"无效的端口号: {port}")
                                result.valid = False

        # 验证dlp配置
        if "dlp" in data:
            dlp = data["dlp"]
            if not isinstance(dlp, dict):
                result.errors.append("dlp必须是对象")
                result.valid = False

        # 验证ssrf配置
        if "ssrf" in data:
            ssrf = data["ssrf"]
            if not isinstance(ssrf, dict):
                result.errors.append("ssrf必须是对象")
                result.valid = False

        # 验证prompt_injection配置
        if "prompt_injection" in data:
            pi = data["prompt_injection"]
            if not isinstance(pi, dict):
                result.errors.append("prompt_injection必须是对象")
                result.valid = False

        # 验证monitor配置
        if "monitor" in data:
            monitor = data["monitor"]
            if not isinstance(monitor, dict):
                result.errors.append("monitor必须是对象")
                result.valid = False
            else:
                valid_levels = ["DEBUG", "INFO", "WARNING", "ERROR", "CRITICAL"]
                if "log_level" in monitor and monitor["log_level"] not in valid_levels:
                    result.warnings.append(
                        f"无效的日志级别: {monitor['log_level']}"
                    )

        # 验证report配置
        if "report" in data:
            report = data["report"]
            if not isinstance(report, dict):
                result.errors.append("report必须是对象")
                result.valid = False
            else:
                valid_formats = ["json", "html", "markdown", "table"]
                if "default_format" in report and report["default_format"] not in valid_formats:
                    result.warnings.append(
                        f"无效的报告格式: {report['default_format']}"
                    )

        # 验证custom_rules
        if "custom_rules" in data:
            if not isinstance(data["custom_rules"], list):
                result.errors.append("custom_rules必须是数组")
                result.valid = False

        return result

    def merge_config(self, base: Dict[str, Any], override: Dict[str, Any]) -> Dict[str, Any]:
        """深度合并两个配置字典，override覆盖base。

        Args:
            base: 基础配置
            override: 覆盖配置

        Returns:
            合并后的配置字典
        """
        result = copy.deepcopy(base)

        for key, value in override.items():
            if key in result and isinstance(result[key], dict) and isinstance(value, dict):
                result[key] = self.merge_config(result[key], value)
            elif key in result and isinstance(result[key], list) and isinstance(value, list):
                result[key] = value
            else:
                result[key] = copy.deepcopy(value)

        return result

    def get_config(self, name: str = "default") -> Optional[PolicyConfig]:
        """获取指定名称的配置。

        Args:
            name: 配置名称

        Returns:
            PolicyConfig或None
        """
        return self._configs.get(name)

    def list_configs(self) -> List[Dict[str, Any]]:
        """列出所有已加载的配置。

        Returns:
            配置信息列表
        """
        return [
            {
                "name": config.name,
                "version": config.version,
                "description": config.description,
            }
            for config in self._configs.values()
        ]

    def create_config(
        self,
        name: str,
        base: str = "default",
        overrides: Optional[Dict[str, Any]] = None,
    ) -> PolicyConfig:
        """基于现有配置创建新配置。

        Args:
            name: 新配置名称
            base: 基础配置名称
            overrides: 覆盖配置

        Returns:
            新的PolicyConfig

        Raises:
            ValueError: 基础配置不存在
        """
        base_config = self._configs.get(base)
        if not base_config:
            raise ValueError(f"基础配置不存在: {base}")

        base_data = base_config.to_dict()
        if overrides:
            merged_data = self.merge_config(base_data, overrides)
        else:
            merged_data = base_data

        merged_data["name"] = name
        merged_data["metadata"]["created_at"] = time.strftime("%Y-%m-%d %H:%M:%S")

        new_config = PolicyConfig.from_dict(merged_data)
        self._configs[name] = new_config

        self._logger.info(f"已创建配置: {name} (基于: {base})")
        return new_config

    def export_config(self, name: str) -> Optional[str]:
        """导出配置为JSON字符串。

        Args:
            name: 配置名称

        Returns:
            JSON字符串或None
        """
        config = self._configs.get(name)
        if not config:
            return None
        return json.dumps(config.to_dict(), indent=2, ensure_ascii=False)
