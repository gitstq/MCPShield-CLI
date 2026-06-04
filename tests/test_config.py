"""
配置管理测试

测试ConfigManager的加载、保存、验证和合并功能。
"""

import json
import os
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from mcp_shield.config.manager import ConfigManager, PolicyConfig, ValidationResult


class TestValidationResult(unittest.TestCase):
    """ValidationResult测试。"""

    def test_default_valid(self) -> None:
        result = ValidationResult()
        self.assertTrue(result.valid)
        self.assertEqual(result.errors, [])
        self.assertEqual(result.warnings, [])

    def test_to_dict(self) -> None:
        result = ValidationResult(valid=False, errors=["error1"])
        d = result.to_dict()
        self.assertFalse(d["valid"])
        self.assertEqual(d["errors"], ["error1"])


class TestPolicyConfig(unittest.TestCase):
    """PolicyConfig测试。"""

    def test_default_values(self) -> None:
        config = PolicyConfig()
        self.assertEqual(config.name, "default")
        self.assertEqual(config.version, "1.0")

    def test_from_dict(self) -> None:
        data = {
            "name": "test",
            "version": "2.0",
            "description": "Test policy",
            "outbound": {"enabled": True},
            "dlp": {"enabled": False},
        }
        config = PolicyConfig.from_dict(data)
        self.assertEqual(config.name, "test")
        self.assertEqual(config.version, "2.0")
        self.assertTrue(config.outbound["enabled"])
        self.assertFalse(config.dlp["enabled"])

    def test_to_dict(self) -> None:
        config = PolicyConfig(name="test", version="1.0")
        d = config.to_dict()
        self.assertEqual(d["name"], "test")
        self.assertEqual(d["version"], "1.0")
        self.assertIn("outbound", d)
        self.assertIn("dlp", d)


class TestConfigManager(unittest.TestCase):
    """ConfigManager测试。"""

    def setUp(self) -> None:
        self.temp_dir = tempfile.mkdtemp()
        self.config_path = os.path.join(self.temp_dir, "test_policy.json")

    def tearDown(self) -> None:
        if os.path.exists(self.temp_dir):
            for f in os.listdir(self.temp_dir):
                os.remove(os.path.join(self.temp_dir, f))
            os.rmdir(self.temp_dir)

    def test_default_config_loaded(self) -> None:
        mgr = ConfigManager()
        config = mgr.get_config("default")
        self.assertIsNotNone(config)
        self.assertEqual(config.name, "default")

    def test_save_and_load_config(self) -> None:
        mgr = ConfigManager()
        config = PolicyConfig(
            name="test-save",
            version="1.0",
            description="Test save",
            outbound={"enabled": True, "blocked_ports": [22, 23]},
        )
        mgr.save_config(config, self.config_path)

        self.assertTrue(os.path.exists(self.config_path))

        loaded = mgr.load_config(self.config_path)
        self.assertEqual(loaded.name, "test-save")
        self.assertEqual(loaded.outbound["blocked_ports"], [22, 23])

    def test_load_nonexistent_file(self) -> None:
        mgr = ConfigManager()
        with self.assertRaises(FileNotFoundError):
            mgr.load_config("/nonexistent/path/config.json")

    def test_load_invalid_json(self) -> None:
        with open(self.config_path, "w") as f:
            f.write("not json content")
        mgr = ConfigManager()
        with self.assertRaises(json.JSONDecodeError):
            mgr.load_config(self.config_path)

    def test_validate_valid_config(self) -> None:
        mgr = ConfigManager()
        data = {
            "name": "test",
            "version": "1.0",
            "outbound": {
                "blocked_ports": [22, 80],
            },
        }
        result = mgr.validate_config(data)
        self.assertTrue(result.valid)

    def test_validate_missing_name(self) -> None:
        mgr = ConfigManager()
        data = {"version": "1.0"}
        result = mgr.validate_config(data)
        self.assertFalse(result.valid)
        self.assertIn("name", str(result.errors))

    def test_validate_invalid_port(self) -> None:
        mgr = ConfigManager()
        data = {
            "name": "test",
            "version": "1.0",
            "outbound": {
                "blocked_ports": [99999],  # 超出范围
            },
        }
        result = mgr.validate_config(data)
        self.assertFalse(result.valid)

    def test_validate_invalid_log_level(self) -> None:
        mgr = ConfigManager()
        data = {
            "name": "test",
            "version": "1.0",
            "monitor": {
                "log_level": "INVALID",
            },
        }
        result = mgr.validate_config(data)
        self.assertTrue(result.valid)  # 仍然有效，但有警告
        self.assertGreater(len(result.warnings), 0)

    def test_validate_non_dict(self) -> None:
        mgr = ConfigManager()
        result = mgr.validate_config("not a dict")
        self.assertFalse(result.valid)

    def test_merge_config(self) -> None:
        mgr = ConfigManager()
        base = {
            "name": "base",
            "outbound": {
                "enabled": True,
                "blocked_ports": [22, 23],
            },
            "dlp": {
                "enabled": True,
            },
        }
        override = {
            "outbound": {
                "blocked_ports": [22, 23, 445],
            },
            "dlp": {
                "enabled": False,
            },
        }
        merged = mgr.merge_config(base, override)
        self.assertEqual(merged["name"], "base")
        self.assertEqual(merged["outbound"]["blocked_ports"], [22, 23, 445])
        self.assertFalse(merged["dlp"]["enabled"])

    def test_merge_config_new_key(self) -> None:
        mgr = ConfigManager()
        base = {"name": "base"}
        override = {"version": "2.0", "new_key": "value"}
        merged = mgr.merge_config(base, override)
        self.assertEqual(merged["version"], "2.0")
        self.assertEqual(merged["new_key"], "value")

    def test_create_config(self) -> None:
        mgr = ConfigManager()
        new_config = mgr.create_config(
            name="custom",
            base="default",
            overrides={"outbound": {"blocked_ports": [22]}},
        )
        self.assertEqual(new_config.name, "custom")
        self.assertEqual(new_config.outbound["blocked_ports"], [22])

    def test_create_config_invalid_base(self) -> None:
        mgr = ConfigManager()
        with self.assertRaises(ValueError):
            mgr.create_config(name="custom", base="nonexistent")

    def test_list_configs(self) -> None:
        mgr = ConfigManager()
        configs = mgr.list_configs()
        self.assertGreater(len(configs), 0)

    def test_export_config(self) -> None:
        mgr = ConfigManager()
        exported = mgr.export_config("default")
        self.assertIsNotNone(exported)
        data = json.loads(exported)
        self.assertEqual(data["name"], "default")

    def test_export_nonexistent_config(self) -> None:
        mgr = ConfigManager()
        exported = mgr.export_config("nonexistent")
        self.assertIsNone(exported)

    def test_save_default_config(self) -> None:
        mgr = ConfigManager()
        mgr.save_default_config(self.config_path)
        self.assertTrue(os.path.exists(self.config_path))
        with open(self.config_path, "r") as f:
            data = json.load(f)
        self.assertEqual(data["name"], "default")


if __name__ == "__main__":
    unittest.main()
