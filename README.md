# sysdig-mcp

[![Sysdig MCP server](https://mcprush.com/badge/sysdig-mcp/card.svg)](https://mcprush.com/to/sysdig-mcp?ref=badge)

[![CI](https://github.com/YashkumarNavadiya/sysdig-mcp/actions/workflows/ci.yml/badge.svg)](https://github.com/YashkumarNavadiya/sysdig-mcp/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)

Token-efficient, zero-dependency **MCP server for Sysdig Secure & Sysdig Monitor** — inspect Falco runtime events, container vulnerabilities, CSPM posture, PromQL metrics, alerts, and agents.

## Installation
```json
{
  "mcpServers": {
    "sysdig": {
      "command": "uvx",
      "args": ["sysdig-mcp"],
      "env": {
        "SYSDIG_API_URL": "https://secure.sysdig.com",
        "SYSDIG_API_TOKEN": "your-api-token"
      }
    }
  }
}
```

## License
MIT — see [LICENSE](LICENSE).

---

*Independent community MCP server; not affiliated with Sysdig Inc.*

<!-- mcp-name: io.github.YashkumarNavadiya/sysdig-mcp -->

## Enterprise SSO (OAuth 2.1 + PKCE) — Optional

Static API key / token auth remains the **default** — if you already set your standard API token env var, no OAuth setup is required.

For enterprise SSO (Okta, Microsoft Entra ID, Google Workspace, Ping, or native OIDC), configure:

```bash
export SYSDIG_OAUTH_CLIENT_ID="your-public-client-id"
export SYSDIG_OAUTH_AUTH_URL="https://sso.example.com/oauth2/authorize"
export SYSDIG_OAUTH_TOKEN_URL="https://sso.example.com/oauth2/token"
export SYSDIG_OAUTH_SCOPE="openid profile email"  # optional
```

Then run the `sysdig_oauth` tool with `{"action": "login"}` to complete browser PKCE login (tokens are stored locally with `0600` permissions and auto-refreshed), or pass a gateway-issued token directly via `SYSDIG_OAUTH_TOKEN`.
