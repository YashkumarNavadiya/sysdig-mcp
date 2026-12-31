from __future__ import annotations

import json
import logging
import os
import ssl
import sys
import urllib.error
import urllib.parse
import urllib.request
from typing import Any

logger = logging.getLogger("sysdig_mcp")


TOOLS: list[dict[str, Any]] = [
    {
        "name": "sysdig_status",
        "description": "Check Sysdig API connectivity and user identity",
        "inputSchema": {
            "type": "object",
            "properties": {}
        }
    },
    {
        "name": "sysdig_secure",
        "description": "Sysdig Secure ops: list_events, get_event, list_policies, list_rules, list_vulnerabilities, list_posture_zones, list_compliance_controls",
        "inputSchema": {
            "type": "object",
            "properties": {
                "action": {
                    "type": "string",
                    "enum": [
                        "list_events",
                        "get_event",
                        "list_policies",
                        "list_rules",
                        "list_vulnerabilities",
                        "list_posture_zones",
                        "list_compliance_controls"
                    ]
                },
                "params": {
                    "type": "object",
                    "default": {}
                }
            },
            "required": [
                "action"
            ]
        }
    },
    {
        "name": "sysdig_monitor",
        "description": "Sysdig Monitor ops: query_promql, list_alerts, list_dashboards, list_agents",
        "inputSchema": {
            "type": "object",
            "properties": {
                "action": {
                    "type": "string",
                    "enum": [
                        "query_promql",
                        "list_alerts",
                        "list_dashboards",
                        "list_agents"
                    ]
                },
                "params": {
                    "type": "object",
                    "default": {}
                }
            },
            "required": [
                "action"
            ]
        }
    },
    {
        "name": "sysdig_batch",
        "description": "Execute multiple sysdig_secure or sysdig_monitor steps in one MCP call",
        "inputSchema": {
            "type": "object",
            "properties": {
                "steps": {
                    "type": "array",
                    "items": {
                        "type": "object"
                    }
                }
            },
            "required": [
                "steps"
            ]
        }
    }
]


def _get_config() -> tuple[str, dict[str, str], ssl.SSLContext]:
    base_url = os.environ.get("SYSDIG_API_URL", "https://secure.sysdig.com").strip().rstrip("/")
    if not (base_url.startswith("https://") or base_url.startswith("http://")):
        raise ValueError("SYSDIG_API_URL must start with https:// or http://")
    token = os.environ.get("SYSDIG_API_TOKEN", "").strip()
    if not token:
        raise RuntimeError("SYSDIG_API_TOKEN must be set")
    headers = {"Accept": "application/json", "Content-Type": "application/json", "Authorization": f"Bearer {token}"}
    verify = os.environ.get("SYSDIG_VERIFY_SSL", "true").strip().lower() not in ("0", "false", "no")
    ctx = ssl.create_default_context()
    if not verify:
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
    return base_url, headers, ctx


def _sysdig_request(path: str, method: str = "GET", payload: dict[str, Any] | None = None) -> Any:
    base_url, headers, ctx = _get_config()
    data = json.dumps(payload).encode("utf-8") if payload is not None else None
    req = urllib.request.Request(f"{base_url}{path}", data=data, headers=headers, method=method)  # nosec B310 - validated http/https scheme
    try:
        with urllib.request.urlopen(req, context=ctx, timeout=60) as resp:  # nosec B310
            raw = resp.read().decode("utf-8").strip()
            return json.loads(raw) if raw else {}
    except urllib.error.HTTPError as exc:
        body = exc.read().decode("utf-8", errors="replace")[:500]
        raise RuntimeError(f"Sysdig HTTP {exc.code}: {body}") from exc


def _dispatch_tool(name: str, args: dict[str, Any]) -> Any:
    if name == "sysdig_status":
        return _sysdig_request("/api/user/me")
    if name == "sysdig_secure":
        act = args["action"]
        p = args.get("params", {})
        limit = int(p.get("limit", 50))
        if act == "list_events":
            return _sysdig_request(f"/secure/events/v1/events?limit={limit}")
        if act == "get_event":
            eid = urllib.parse.quote(str(p["event_id"]), safe="")
            return _sysdig_request(f"/secure/events/v1/events/{eid}")
        if act == "list_policies":
            return _sysdig_request("/api/v2/policies")
        if act == "list_rules":
            return _sysdig_request("/secure/rules/v1/rules")
        if act == "list_vulnerabilities":
            return _sysdig_request(f"/secure/vulnerability/v1/runtime-results?limit={limit}")
        if act == "list_posture_zones":
            return _sysdig_request("/api/cspm/v1/policy/zones")
        if act == "list_compliance_controls":
            return _sysdig_request("/api/cspm/v1/compliance/controls")
        raise ValueError(f"Unknown Secure action: {act}")
    if name == "sysdig_monitor":
        act = args["action"]
        p = args.get("params", {})
        if act == "query_promql":
            q = urllib.parse.urlencode({"query": str(p["query"])})
            return _sysdig_request(f"/prometheus/api/v1/query?{q}")
        if act == "list_alerts":
            return _sysdig_request("/api/v2/alerts")
        if act == "list_dashboards":
            return _sysdig_request("/api/v3/dashboards")
        if act == "list_agents":
            return _sysdig_request("/api/agents/v1/agents")
        raise ValueError(f"Unknown Monitor action: {act}")
    if name == "sysdig_batch":
        results = []
        for idx, step in enumerate(args.get("steps", [])):
            tname = step.get("tool", "")
            if tname == "sysdig_batch":
                raise ValueError("Nested sysdig_batch not allowed")
            results.append({"step": idx, "tool": tname, "result": _dispatch_tool(tname, step.get("args", {}))})
        return {"completed": len(results), "results": results}
    raise ValueError(f"Unknown tool: {name}")


def handle_rpc_request(req: dict[str, Any]) -> dict[str, Any] | None:
    req_id = req.get("id")
    method = req.get("method")
    if method == "notifications/initialized":
        return None
    if method == "ping":
        return {"jsonrpc": "2.0", "id": req_id, "result": {}}
    if method == "initialize":
        return {"jsonrpc": "2.0", "id": req_id, "result": {"protocolVersion": "2024-11-05", "capabilities": {"tools": {}, "prompts": {}, "resources": {}}, "serverInfo": {"name": "sysdig-mcp", "version": "0.1.0"}}}
    if method == "tools/list":
        return {"jsonrpc": "2.0", "id": req_id, "result": {"tools": TOOLS}}
    if method == "prompts/list":
        return {"jsonrpc": "2.0", "id": req_id, "result": {"prompts": [{"name": "runtime_triage", "description": "List recent Sysdig Secure Falco events and runtime vulnerabilities", "arguments": []}]}}
    if method == "resources/list":
        return {"jsonrpc": "2.0", "id": req_id, "result": {"resources": [{"uri": "sysdig://capabilities", "name": "Sysdig MCP Capabilities", "mimeType": "application/json"}]}}
    if method == "resources/read":
        uri = str((req.get("params") or {}).get("uri") or "")
        if uri == "sysdig://capabilities":
            return {"jsonrpc": "2.0", "id": req_id, "result": {"contents": [{"uri": uri, "mimeType": "application/json", "text": json.dumps({"tools": [t["name"] for t in TOOLS]})}]}}
        return {"jsonrpc": "2.0", "id": req_id, "error": {"code": -32602, "message": f"Unknown resource: {uri}"}}
    if method == "tools/call":
        params = req.get("params", {})
        try:
            res = _dispatch_tool(params.get("name", ""), params.get("arguments", {}))
            return {"jsonrpc": "2.0", "id": req_id, "result": {"content": [{"type": "text", "text": json.dumps(res, indent=2)}]}}
        except Exception as exc:
            logger.exception("Tool failed")
            return {"jsonrpc": "2.0", "id": req_id, "result": {"isError": True, "content": [{"type": "text", "text": f"{type(exc).__name__}: {exc}"}]}}
    return {"jsonrpc": "2.0", "id": req_id, "error": {"code": -32601, "message": f"Method not found: {method}"}}


def main() -> None:
    logging.basicConfig(stream=sys.stderr, level=getattr(logging, os.environ.get("LOG_LEVEL", "WARNING").upper(), logging.WARNING))
    for line in sys.stdin:
        raw = line.strip()
        if not raw:
            continue
        try:
            req = json.loads(raw)
        except json.JSONDecodeError as exc:
            sys.stdout.write(json.dumps({"jsonrpc": "2.0", "id": None, "error": {"code": -32700, "message": str(exc)}}) + "\n")
            sys.stdout.flush()
            continue
        resp = handle_rpc_request(req)
        if resp is not None:
            sys.stdout.write(json.dumps(resp) + "\n")
            sys.stdout.flush()


if __name__ == "__main__":
    main()
