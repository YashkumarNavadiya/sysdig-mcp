import json
import os
from unittest.mock import MagicMock, patch
from sysdig_mcp.server import TOOLS, handle_rpc_request


def test_sysdig_mocked():
    assert len(TOOLS) == 5
    os.environ["SYSDIG_API_TOKEN"] = "token"
    mock_resp = MagicMock()
    mock_resp.__enter__.return_value = mock_resp
    mock_resp.read.return_value = json.dumps({"data": [{"id": "evt1", "severity": 7}]}).encode("utf-8")
    with patch("sysdig_mcp.server.urllib.request.urlopen", return_value=mock_resp):
        res = handle_rpc_request({"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": "sysdig_secure", "arguments": {"action": "list_events"}}})
        assert json.loads(res["result"]["content"][0]["text"])["data"][0]["id"] == "evt1"
