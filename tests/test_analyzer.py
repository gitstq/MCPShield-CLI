"""
MCP流量分析引擎测试

测试MCPRequest、MCPResponse解析和MCPAnalyzer分析功能。
"""

import json
import sys
import os
import unittest

# 确保可以导入项目模块
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from mcp_shield.engine.analyzer import (
    MCPRequest,
    MCPResponse,
    MCPAnalyzer,
    AnalysisResult,
    RequestType,
    ThreatLevel,
)


class TestMCPRequest(unittest.TestCase):
    """MCPRequest解析测试。"""

    def test_from_json_valid_request(self) -> None:
        """测试从有效JSON创建MCPRequest。"""
        data = {
            "jsonrpc": "2.0",
            "method": "tools/call",
            "params": {
                "name": "execute_query",
                "arguments": {"query": "SELECT 1"},
            },
            "id": 1,
        }
        request = MCPRequest.from_json(json.dumps(data))
        self.assertIsNotNone(request)
        self.assertEqual(request.method, "tools/call")
        self.assertEqual(request.tool_name, "execute_query")
        self.assertEqual(request.request_type, RequestType.TOOL_CALL)

    def test_from_json_invalid_json(self) -> None:
        """测试从无效JSON创建MCPRequest。"""
        request = MCPRequest.from_json("not json")
        self.assertIsNone(request)

    def test_from_json_not_jsonrpc(self) -> None:
        """测试非JSON-RPC格式。"""
        request = MCPRequest.from_json('{"method": "test"}')
        self.assertIsNone(request)

    def test_classify_tool_call(self) -> None:
        """测试工具调用分类。"""
        data = {
            "jsonrpc": "2.0",
            "method": "tools/call",
            "params": {"name": "get_weather"},
            "id": 1,
        }
        request = MCPRequest(data)
        self.assertEqual(request.request_type, RequestType.TOOL_CALL)
        self.assertEqual(request.tool_name, "get_weather")

    def test_classify_resource_read(self) -> None:
        """测试资源读取分类。"""
        data = {
            "jsonrpc": "2.0",
            "method": "resources/read",
            "params": {"uri": "file:///etc/config.json"},
            "id": 2,
        }
        request = MCPRequest(data)
        self.assertEqual(request.request_type, RequestType.RESOURCE_READ)
        self.assertEqual(request.resource_uri, "file:///etc/config.json")

    def test_classify_prompt(self) -> None:
        """测试Prompt分类。"""
        data = {
            "jsonrpc": "2.0",
            "method": "prompts/get",
            "params": {"name": "system_prompt"},
            "id": 3,
        }
        request = MCPRequest(data)
        self.assertEqual(request.request_type, RequestType.PROMPT)
        self.assertEqual(request.prompt_name, "system_prompt")

    def test_classify_initialize(self) -> None:
        """测试初始化请求分类。"""
        data = {
            "jsonrpc": "2.0",
            "method": "initialize",
            "params": {"protocolVersion": "2024-11-05"},
            "id": 4,
        }
        request = MCPRequest(data)
        self.assertEqual(request.request_type, RequestType.INITIALIZE)

    def test_classify_ping(self) -> None:
        """测试ping请求分类。"""
        data = {
            "jsonrpc": "2.0",
            "method": "ping",
            "id": 5,
        }
        request = MCPRequest(data)
        self.assertEqual(request.request_type, RequestType.PING)

    def test_get_arguments(self) -> None:
        """测试获取参数。"""
        data = {
            "jsonrpc": "2.0",
            "method": "tools/call",
            "params": {
                "name": "search",
                "arguments": {"keyword": "test", "limit": 10},
            },
            "id": 1,
        }
        request = MCPRequest(data)
        args = request.get_arguments()
        self.assertEqual(args["keyword"], "test")
        self.assertEqual(args["limit"], 10)

    def test_to_dict(self) -> None:
        """测试转换为字典。"""
        data = {
            "jsonrpc": "2.0",
            "method": "tools/call",
            "params": {"name": "test"},
            "id": 1,
        }
        request = MCPRequest(data)
        d = request.to_dict()
        self.assertEqual(d["method"], "tools/call")
        self.assertEqual(d["request_type"], "tool_call")


class TestMCPResponse(unittest.TestCase):
    """MCPResponse解析测试。"""

    def test_from_json_success(self) -> None:
        """测试成功响应解析。"""
        data = {
            "jsonrpc": "2.0",
            "result": {
                "content": [{"type": "text", "text": "Hello"}],
            },
            "id": 1,
        }
        response = MCPResponse.from_json(json.dumps(data))
        self.assertIsNotNone(response)
        self.assertFalse(response.is_error)
        content = response.get_content()
        self.assertEqual(len(content), 1)
        self.assertEqual(content[0]["text"], "Hello")

    def test_from_json_error(self) -> None:
        """测试错误响应解析。"""
        data = {
            "jsonrpc": "2.0",
            "error": {
                "code": -32600,
                "message": "Invalid Request",
            },
            "id": 1,
        }
        response = MCPResponse.from_json(json.dumps(data))
        self.assertIsNotNone(response)
        self.assertTrue(response.is_error)
        self.assertEqual(response.error_code, -32600)
        self.assertEqual(response.error_message, "Invalid Request")

    def test_from_json_invalid(self) -> None:
        """测试无效JSON。"""
        response = MCPResponse.from_json("not json")
        self.assertIsNone(response)

    def test_to_dict(self) -> None:
        """测试转换为字典。"""
        data = {
            "jsonrpc": "2.0",
            "result": {"status": "ok"},
            "id": 1,
        }
        response = MCPResponse(data)
        d = response.to_dict()
        self.assertFalse(d["is_error"])
        self.assertEqual(d["id"], 1)


class TestMCPAnalyzer(unittest.TestCase):
    """MCPAnalyzer分析引擎测试。"""

    def setUp(self) -> None:
        """设置测试。"""
        self.analyzer = MCPAnalyzer()

    def test_analyze_safe_request(self) -> None:
        """测试安全请求分析。"""
        data = {
            "jsonrpc": "2.0",
            "method": "ping",
            "id": 1,
        }
        request = MCPRequest(data)
        result = self.analyzer.analyze_request(request)
        self.assertTrue(result.is_safe)
        self.assertGreaterEqual(result.score, 90)

    def test_analyze_tool_call(self) -> None:
        """测试工具调用分析。"""
        data = {
            "jsonrpc": "2.0",
            "method": "tools/call",
            "params": {
                "name": "execute_query",
                "arguments": {"query": "SELECT * FROM users"},
            },
            "id": 1,
        }
        request = MCPRequest(data)
        result = self.analyzer.analyze_request(request)
        # 工具调用应该有一些风险扣分
        self.assertIsInstance(result, AnalysisResult)
        self.assertIsInstance(result.score, float)

    def test_analyze_risky_tool(self) -> None:
        """测试高风险工具分析。"""
        data = {
            "jsonrpc": "2.0",
            "method": "tools/call",
            "params": {
                "name": "shell_exec",
                "arguments": {"command": "rm -rf /"},
            },
            "id": 1,
        }
        request = MCPRequest(data)
        result = self.analyzer.analyze_request(request)
        # shell_exec 应该有高风险
        self.assertLess(result.score, 80)
        self.assertFalse(result.is_safe)

    def test_analyze_resource_with_sensitive_path(self) -> None:
        """测试敏感路径资源访问分析。"""
        data = {
            "jsonrpc": "2.0",
            "method": "resources/read",
            "params": {"uri": "file:///etc/passwd"},
            "id": 1,
        }
        request = MCPRequest(data)
        result = self.analyzer.analyze_request(request)
        self.assertLess(result.score, 80)

    def test_analyze_response_with_error(self) -> None:
        """测试错误响应分析。"""
        data = {
            "jsonrpc": "2.0",
            "error": {"code": -32601, "message": "Method not found"},
            "id": 1,
        }
        response = MCPResponse(data)
        result = self.analyzer.analyze_response(response)
        self.assertIsInstance(result, AnalysisResult)

    def test_analyze_response_with_sensitive_content(self) -> None:
        """测试敏感内容响应分析。"""
        data = {
            "jsonrpc": "2.0",
            "result": {
                "content": [
                    {"type": "text", "text": "API_KEY=sk-1234567890abcdef1234567890abcdef"},
                ],
            },
            "id": 1,
        }
        response = MCPResponse(data)
        result = self.analyzer.analyze_response(response)
        # 应该检测到API Key泄露，分数下降
        self.assertLessEqual(result.score, 90)

    def test_detect_anomalies_high_frequency(self) -> None:
        """测试高频请求异常检测。"""
        import time
        traffic = []
        now = time.time()
        for i in range(10):
            traffic.append({
                "type": "request",
                "timestamp": now + i * 0.01,  # 10ms间隔
                "method": "tools/call",
            })
        anomalies = self.analyzer.detect_anomalies(traffic)
        # 高频请求应该被检测到
        self.assertGreater(len(anomalies), 0)
        anomaly_types = [a["type"] for a in anomalies]
        self.assertIn("high_frequency", anomaly_types)

    def test_detect_anomalies_high_error_rate(self) -> None:
        """测试高错误率异常检测。"""
        import time
        traffic = []
        now = time.time()
        for i in range(10):
            traffic.append({
                "type": "request",
                "timestamp": now + i * 1.0,
                "is_error": i < 5,  # 50%错误率
            })
        anomalies = self.analyzer.detect_anomalies(traffic)
        anomaly_types = [a["type"] for a in anomalies]
        self.assertIn("high_error_rate", anomaly_types)

    def test_get_traffic_stats(self) -> None:
        """测试流量统计。"""
        data = {
            "jsonrpc": "2.0",
            "method": "ping",
            "id": 1,
        }
        request = MCPRequest(data)
        self.analyzer.analyze_request(request)

        stats = self.analyzer.get_traffic_stats()
        self.assertEqual(stats["total_requests"], 1)
        self.assertGreater(stats["avg_score"], 0)

    def test_analysis_result_to_dict(self) -> None:
        """测试AnalysisResult序列化。"""
        result = AnalysisResult(
            is_safe=True,
            threat_level=ThreatLevel.NONE,
            score=95.0,
        )
        d = result.to_dict()
        self.assertTrue(d["is_safe"])
        self.assertEqual(d["threat_level"], "NONE")
        self.assertEqual(d["score"], 95.0)


if __name__ == "__main__":
    unittest.main()
