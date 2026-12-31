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
