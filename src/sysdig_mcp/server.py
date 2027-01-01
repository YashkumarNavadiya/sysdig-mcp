from __future__ import annotations

import argparse
import json
import logging
import os
import ssl
import sys
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path
from typing import Any

from sysdig_mcp.http_transport import serve_http

from sysdig_mcp.oauth_pkce import TokenStore, is_token_expired, login_with_pkce, refresh_access_token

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
    },
    {
        "name": "sysdig_oauth",
        "description": "Manage optional OAuth 2.1 + PKCE SSO authentication for sysdig-mcp (status, login, logout)",
        "inputSchema": {
            "type": "object",
            "properties": {
                "action": {
                    "type": "string",
                    "enum": [
                        "status",
                        "login",
                        "logout"
                    ],
                    "description": "OAuth action to perform"
                },
                "scope": {
                    "type": "string",
                    "description": "Optional OAuth scopes (defaults to openid profile email)"
                }
            },
            "required": [
                "action"
            ]
        }
    }
]

def _oauth_token_store() -> TokenStore:
    custom = os.environ.get("SYSDIG_OAUTH_TOKEN_FILE", "").strip()
    path = Path(custom).expanduser() if custom else Path.home() / ".config" / "sysdig-mcp" / "oauth_token.json"
    return TokenStore(path)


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
    if name == "sysdig_oauth":
        act = args["action"]
        store = _oauth_token_store()
        if act == "status":
            tok = store.load()
            return {
                "has_cached_token": bool(tok and tok.get("access_token")),
                "expired": is_token_expired(tok) if tok else True,
                "oauth_configured": bool(os.environ.get("SYSDIG_OAUTH_CLIENT_ID") and os.environ.get("SYSDIG_OAUTH_AUTH_URL") and os.environ.get("SYSDIG_OAUTH_TOKEN_URL")),
                "token_file": str(store.path),
            }
        if act == "logout":
            store.clear()
            return {"logged_out": True}
        if act == "login":
            cid = os.environ.get("SYSDIG_OAUTH_CLIENT_ID", "").strip()
            aurl = os.environ.get("SYSDIG_OAUTH_AUTH_URL", "").strip()
            turl = os.environ.get("SYSDIG_OAUTH_TOKEN_URL", "").strip()
            if not (cid and aurl and turl):
                raise RuntimeError("Set SYSDIG_OAUTH_CLIENT_ID, SYSDIG_OAUTH_AUTH_URL, and SYSDIG_OAUTH_TOKEN_URL")
            scope = str(args.get("scope") or os.environ.get("SYSDIG_OAUTH_SCOPE") or "openid profile email")
            tok = login_with_pkce(auth_url=aurl, token_url=turl, client_id=cid, scope=scope, store=store)
            return {"logged_in": True, "has_refresh_token": bool(tok.get("refresh_token")), "expires_in": tok.get("expires_in")}
        raise ValueError(f"Unknown oauth action: {act}")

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
    parser = argparse.ArgumentParser(add_help=True)
    parser.add_argument("--http", action="store_true", help="Run Streamable HTTP transport instead of stdio")
    parser.add_argument("--host", default=os.environ.get("MCP_HTTP_HOST", "127.0.0.1"))
    parser.add_argument("--port", type=int, default=int(os.environ.get("MCP_HTTP_PORT", "8000")))
    args, _ = parser.parse_known_args()
    if args.http or os.environ.get("MCP_TRANSPORT", "").strip().lower() == "http":
        serve_http(server_name="sysdig-mcp", tools_count=len(TOOLS), rpc_handler=handle_rpc_request, host=args.host, port=args.port)
        return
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
