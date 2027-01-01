# sysdig-mcp

[![Sysdig MCP server](https://mcprush.com/badge/sysdig-mcp/card.svg)](https://mcprush.com/to/sysdig-mcp?ref=badge)

[![PyPI](https://img.shields.io/pypi/v/sysdig-mcp.svg)](https://pypi.org/project/sysdig-mcp/) [![CI](https://github.com/YashkumarNavadiya/sysdig-mcp/actions/workflows/ci.yml/badge.svg)](https://github.com/YashkumarNavadiya/sysdig-mcp/actions/workflows/ci.yml) [![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE) [![MCP Registry](https://img.shields.io/badge/MCP_Registry-Published-38bdf8.svg)](https://registry.modelcontextprotocol.io/)

Token-efficient, zero-dependency Model Context Protocol (MCP) server for Sysdig Secure & Sysdig Monitor REST API

## Highlights

- **Zero runtime dependencies** — pure Python standard library (`urllib`, `json`, `subprocess`, `ssl`), minimal supply-chain footprint.
- **Token-efficient output** — compact structured JSON responses designed to conserve LLM context.
- **Dual transport** — `stdio` (default for desktop clients) and `--http` (Streamable HTTP on `127.0.0.1:8000/mcp`).
- **Token-first + optional Enterprise SSO** — works immediately with static API tokens, with optional OAuth 2.1 + PKCE (`0600` local token cache).

## Quickstart & Client Configuration

### Claude Desktop / Cursor / VS Code (`uvx`)

```json
{
  "mcpServers": {
    "sysdig": {
      "command": "uvx",
      "args": [
        "sysdig-mcp"
      ],
      "env": {
        "SYSDIG_API_TOKEN": "your-sysdig-api-token",
        "SYSDIG_API_URL": "your-sysdig-api-url"
      }
    }
  }
}
```

### CLI Usage (`pip` / `pipx`)

```bash
pip install sysdig-mcp
sysdig-mcp           # stdio (default)
sysdig-mcp --http    # Streamable HTTP on 127.0.0.1:8000/mcp
```

## Tools (5)

| Tool | Description | Parameters |
|---|---|---|
| `sysdig_status` | Check Sysdig API connectivity and user identity | — |
| `sysdig_secure` | Sysdig Secure ops: list_events, get_event, list_policies, list_rules, list_vulnerabilities, list_posture_zones, list_compliance_controls | `action`*, `params` |
| `sysdig_monitor` | Sysdig Monitor ops: query_promql, list_alerts, list_dashboards, list_agents | `action`*, `params` |
| `sysdig_batch` | Execute multiple sysdig_secure or sysdig_monitor steps in one MCP call | `steps`* |
| `sysdig_oauth` | Manage optional OAuth 2.1 + PKCE SSO authentication for sysdig-mcp (status, login, logout) | `action`*, `scope` |

*Parameters marked with `*` are required.*

## Environment Variables

| Variable | Required | Secret | Description |
|---|---|---|---|
| `SYSDIG_API_TOKEN` | No | Yes | Configuration value for SYSDIG_API_TOKEN |
| `SYSDIG_API_URL` | No | No | Configuration value for SYSDIG_API_URL |
| `SYSDIG_VERIFY_SSL` | No | No | Configuration value for SYSDIG_VERIFY_SSL |
| `SYSDIG_OAUTH_CLIENT_ID` | No | No | OAuth 2.1 + PKCE client ID for optional SSO login |
| `SYSDIG_OAUTH_AUTH_URL` | No | No | OAuth 2.1 authorization endpoint URL |
| `SYSDIG_OAUTH_TOKEN_URL` | No | No | OAuth 2.1 token endpoint URL |
| `SYSDIG_OAUTH_TOKEN` | No | Yes | Direct OAuth Bearer token (optional) |

## Enterprise SSO (OAuth 2.1 + PKCE) — Optional

Static API key / token auth remains the **default** — if you configure your standard API token env var, no OAuth setup is required.

For enterprise SSO (Okta, Microsoft Entra ID, Google Workspace, Ping, or native OIDC), configure:

```bash
export SYSDIG_OAUTH_CLIENT_ID="your-public-client-id"
export SYSDIG_OAUTH_AUTH_URL="https://sso.example.com/oauth2/authorize"
export SYSDIG_OAUTH_TOKEN_URL="https://sso.example.com/oauth2/token"
export SYSDIG_OAUTH_SCOPE="openid profile email"  # optional
```

Then invoke the `sysdig_oauth` tool with `{"action": "login"}` to complete browser PKCE login (tokens are cached locally with `0600` permissions and auto-refreshed), or pass a gateway-issued token via `SYSDIG_OAUTH_TOKEN`.

## Security & License

- Scanned with `bandit` and tested with `pytest` on every commit via GitHub Actions CI.
- Dependabot vulnerability alerts and automated security updates enabled.
- **License:** MIT — see [LICENSE](LICENSE).

<!-- mcp-name: io.github.YashkumarNavadiya/sysdig-mcp -->
